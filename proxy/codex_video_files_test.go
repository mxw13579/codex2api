package proxy

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const videoFileFixture = "\x00\x00\x00\x14ftypisom\x00\x00\x00\x00mp42\x00\x00\x00\x08mdat"

type videoFilePart struct{ field, name, value string }

func videoFileRequest(t *testing.T, parts ...videoFilePart) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, p := range parts {
		if p.name == "" {
			if err := w.WriteField(p.field, p.value); err != nil {
				t.Fatal(err)
			}
			continue
		}
		part, err := w.CreateFormFile(p.field, p.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(part, p.value); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/files", &buf)
	r.Header.Set("Content-Type", w.FormDataContentType())
	return r
}

func videoFileUpload(t *testing.T) *http.Request {
	return videoFileRequest(t, videoFilePart{"purpose", "", "user_data"}, videoFilePart{"file", "clip.MP4", videoFileFixture})
}

func callVideoFile(t *testing.T, h *Handler, owner int64, r *http.Request, status int) gjson.Result {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = r
	if owner != 0 {
		c.Set(contextAPIKeyID, owner)
	}
	if r.Method == http.MethodDelete {
		c.Params = gin.Params{{Key: "file_id", Value: strings.TrimPrefix(r.URL.Path, "/v1/files/")}}
		h.deleteVideoFile(c)
	} else {
		h.uploadVideoFile(c)
	}
	body := gjson.ParseBytes(w.Body.Bytes())
	if w.Code != status || !body.IsObject() {
		t.Fatalf("%s: got HTTP %d, expected HTTP %d with JSON object", r.Method, w.Code, status)
	}
	if status >= 400 && (body.Get("error.message").String() == "" || body.Get("error.type").String() == "") {
		t.Fatal("missing OpenAI error")
	}
	return body
}

func TestVideoFileIsolationAndDelete(t *testing.T) {
	h := &Handler{}
	for _, owner := range []int64{0, -1} {
		callVideoFile(t, h, owner, videoFileUpload(t), 401)
	}
	file := callVideoFile(t, h, 7, videoFileUpload(t), 200)
	id := file.Get("id").String()
	if !strings.HasPrefix(id, videoFilePrefix) || id == videoFilePrefix || file.Get("object").String() != "file" ||
		file.Get("filename").String() != "clip.MP4" || file.Get("bytes").Int() != int64(len(videoFileFixture)) ||
		file.Get("purpose").String() != "user_data" || file.Get("status").String() != "processed" ||
		file.Get("expires_at").Int()-file.Get("created_at").Int() != 900 {
		t.Fatal("invalid FileObject")
	}
	del := func(owner int64, status int) gjson.Result {
		return callVideoFile(t, h, owner, httptest.NewRequest(http.MethodDelete, "/v1/files/"+id, nil), status)
	}
	for _, owner := range []int64{0, -1, 8} {
		if h.videoFiles.get(owner, id) != nil {
			t.Fatal("read without ownership")
		}
	}
	del(0, 401)
	del(-1, 401)
	denied := del(8, 404)
	data := h.videoFiles.get(7, id)
	if string(data) != videoFileFixture {
		t.Fatal("owner could not read original data")
	}
	deleted := del(7, 200)
	if string(data) != videoFileFixture {
		t.Fatal("deletion invalidated an in-flight read")
	}
	if deleted.Get("id").String() != id || deleted.Get("object").String() != "file" || !deleted.Get("deleted").Bool() {
		t.Fatal("invalid FileDeleted")
	}
	if del(7, 404).Raw != denied.Raw || h.videoFiles.get(7, id) != nil {
		t.Fatal("deleted and unauthorized files must both appear missing")
	}
}

func TestVideoFileExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Handler{}
		id := callVideoFile(t, h, 1, videoFileUpload(t), 200).Get("id").String()
		time.Sleep(15*time.Minute - time.Nanosecond)
		if h.videoFiles.get(1, id) == nil {
			t.Fatal("expired early")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if len(h.videoFiles.files) != 0 || h.videoFiles.get(1, id) != nil {
			t.Fatal("timer did not free expired file")
		}
		callVideoFile(t, h, 1, httptest.NewRequest(http.MethodDelete, "/v1/files/"+id, nil), 404)
	})
}

func TestVideoFileValidation(t *testing.T) {
	h := &Handler{}
	p := videoFilePart{"purpose", "", "user_data"}
	f := videoFilePart{"file", "clip.mp4", videoFileFixture}
	for _, parts := range [][]videoFilePart{
		{p}, {f}, {p, p, f}, {f, p, f}, {f, {"purpose", "", "other"}},
		{p, f, {"extra", "", "unexpected"}}, {p, {"file", "clip.mov", videoFileFixture}},
		{p, {"file", "clip.mp4", "not a video"}}, {p, {"file", "clip.mp4", videoFileFixture[:16]}},
		{p, {"file", "clip.mp4", "\x00\x00\x00\x10ftypavif\x00\x00\x00\x00"}},
	} {
		callVideoFile(t, h, 1, videoFileRequest(t, parts...), 400)
	}
	callVideoFile(t, h, 1, httptest.NewRequest(http.MethodPost, "/v1/files", nil), 400)
	if len(h.videoFiles.files) != 0 {
		t.Fatal("stored rejected upload")
	}
}

func TestVideoFileSizeLimits(t *testing.T) {
	h := &Handler{}
	r := videoFileUpload(t)
	r.ContentLength = videoUploadMaxBytes + 1
	callVideoFile(t, h, 1, r, 413)
	// Insert padding before the closing boundary or after it, without a declared length.
	padding := make([]byte, videoUploadMaxBytes+1)
	request := func(fileBytes, trailing int) *http.Request {
		r := videoFileUpload(t)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		i := bytes.LastIndex(body, []byte("\r\n--"))
		r.ContentLength = -1
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body[:i]), bytes.NewReader(padding[:fileBytes-len(videoFileFixture)]),
			bytes.NewReader(body[i:]), bytes.NewReader(padding[:trailing])))
		return r
	}
	callVideoFile(t, h, 1, request(len(videoFileFixture), len(padding)), 413)
	callVideoFile(t, h, 1, request(32<<20+1, 0), 413)
	file := callVideoFile(t, h, 1, request(32<<20, 0), 200)
	if file.Get("bytes").Int() != 32<<20 {
		t.Fatal("incorrect size at limit")
	}
	h.videoFiles.remove(1, file.Get("id").String())
}

func TestVideoFileQuotas(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Handler{}
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for range 80 {
			wg.Go(func() {
				if id, _ := h.videoFiles.put(1, []byte(videoFileFixture)); id != "" {
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		if accepted.Load() != 64 {
			t.Fatal("concurrent owner quota not enforced")
		}
		callVideoFile(t, h, 1, videoFileUpload(t), 429)
		for owner := int64(2); owner <= 16; owner++ {
			for range 64 {
				if id, _ := h.videoFiles.put(owner, []byte(videoFileFixture)); id == "" {
					t.Fatal("global quota reached early")
				}
			}
		}
		callVideoFile(t, h, 17, videoFileUpload(t), 429)
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		// Share one immutable synthetic buffer to exercise the 128 MiB accounting.
		data := make([]byte, 32<<20)
		copy(data, videoFileFixture)
		var id string
		for range 4 {
			id, _ = h.videoFiles.put(1, data)
			if id == "" {
				t.Fatal("byte quota reached early")
			}
		}
		callVideoFile(t, h, 2, videoFileUpload(t), 429)
		callVideoFile(t, h, 1, httptest.NewRequest(http.MethodDelete, "/v1/files/"+id, nil), 200)
		callVideoFile(t, h, 2, videoFileUpload(t), 200)
	})
}
