package proxy

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	videoFilePrefix     = "file-c2av-"
	videoFileTTL        = 15 * time.Minute
	videoFileMaxBytes   = 32 << 20
	videoUploadMaxBytes = videoFileMaxBytes + (64 << 10)
	videoStoreMaxBytes  = 128 << 20
	videoStoreMaxFiles  = 1024
	videoOwnerMaxFiles  = 64
)

type videoFile struct {
	owner   int64
	data    []byte
	expires time.Time
	timer   *time.Timer
}

type videoFileStore struct {
	inFlight atomic.Int64
	mu       sync.Mutex
	files    map[string]videoFile
}

// put takes ownership of the upload buffer. Readers borrow it read-only;
// removing the entry does not invalidate a read that has already started.
func (s *videoFileStore) put(owner int64, data []byte) (string, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var used, owned int
	for id, f := range s.files {
		if !now.Before(f.expires) {
			f.timer.Stop()
			delete(s.files, id)
			continue
		}
		used += len(f.data)
		if f.owner == owner {
			owned++
		}
	}
	if owned >= videoOwnerMaxFiles || len(s.files) >= videoStoreMaxFiles || used+len(data) > videoStoreMaxBytes {
		return "", time.Time{}
	}
	if s.files == nil {
		s.files = make(map[string]videoFile)
	}
	id := videoFilePrefix + rand.Text()
	expires := now.Add(videoFileTTL)
	timer := time.AfterFunc(time.Until(expires), func() { s.remove(owner, id) })
	s.files[id] = videoFile{owner: owner, data: data, expires: expires, timer: timer}
	return id, now
}

func (s *videoFileStore) get(owner int64, id string) []byte {
	s.mu.Lock()
	f, ok := s.files[id]
	s.mu.Unlock()
	if !ok || owner <= 0 || owner != f.owner || !time.Now().Before(f.expires) {
		return nil
	}
	return f.data
}

func (s *videoFileStore) remove(owner int64, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[id]
	if !ok || owner <= 0 || owner != f.owner {
		return false
	}
	f.timer.Stop()
	delete(s.files, id)
	return time.Now().Before(f.expires)
}

func (h *Handler) uploadVideoFile(c *gin.Context) {
	owner := requestAPIKeyID(c)
	if owner <= 0 {
		ErrorToGinResponse(c, ErrInvalidAPIKey())
		return
	}
	if !strings.EqualFold(c.ContentType(), "multipart/form-data") {
		ErrorToGinResponse(c, ErrBadRequest("Expected multipart/form-data."))
		return
	}
	tooLarge := func() {
		c.JSON(http.StatusRequestEntityTooLarge, ErrBadRequest("Upload too large. Maximum MP4 size is 32 MiB.").ToGinH())
	}
	size := c.Request.ContentLength
	if size > videoUploadMaxBytes {
		tooLarge()
		return
	}
	// Bound concurrent parsing separately from retained files, including chunked bodies.
	if size <= 0 || size > videoFileMaxBytes {
		size = videoFileMaxBytes
	}
	s := &h.videoFiles
	inFlight := s.inFlight.Add(size)
	defer s.inFlight.Add(-size)
	if inFlight > videoStoreMaxBytes {
		ErrorToGinResponse(c, ErrRateLimited("Too many video uploads in progress."))
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, videoUploadMaxBytes)
	name, data, err := readVideoUpload(c.Request)
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			tooLarge()
		} else {
			ErrorToGinResponse(c, ErrBadRequest("Expected purpose=user_data and one MP4 file with a .mp4 extension."))
		}
		return
	}
	id, created := s.put(owner, data)
	if id == "" {
		ErrorToGinResponse(c, ErrRateLimited("Video file storage limit reached."))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"object": "file", "id": id, "filename": name, "bytes": len(data),
		"purpose": "user_data", "status": "processed", "created_at": created.Unix(),
		"expires_at": created.Add(videoFileTTL).Unix(),
	})
}

// Stream parts rather than letting ParseMultipartForm spill media to disk.
func readVideoUpload(r *http.Request) (string, []byte, error) {
	mr, err := r.MultipartReader()
	if err != nil {
		return "", nil, err
	}
	invalid := errors.New("invalid video upload")
	var name string
	var data []byte
	var purpose bool
	for {
		p, err := mr.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, err
		}
		switch p.FormName() {
		case "purpose":
			if purpose || p.FileName() != "" {
				return "", nil, invalid
			}
			value, err := io.ReadAll(io.LimitReader(p, int64(len("user_data")+1)))
			if err != nil || string(value) != "user_data" {
				return "", nil, invalid
			}
			purpose = true
		case "file":
			if name != "" {
				return "", nil, invalid
			}
			name = p.FileName()
			if len(name) > 255 || !strings.EqualFold(filepath.Ext(name), ".mp4") {
				return "", nil, invalid
			}
			data, err = io.ReadAll(io.LimitReader(p, videoFileMaxBytes+1))
			if err != nil {
				return "", nil, err
			}
			if len(data) > videoFileMaxBytes {
				return "", nil, &http.MaxBytesError{Limit: videoFileMaxBytes}
			}
			if !isVideoMP4(data) {
				return "", nil, invalid
			}
		default:
			return "", nil, invalid
		}
	}
	if !purpose || name == "" {
		return "", nil, invalid
	}
	// The multipart reader stops at the closing boundary, before any epilogue.
	_, err = io.Copy(io.Discard, r.Body)
	return name, data, err
}

func isVideoMP4(data []byte) bool {
	if len(data) < 16 || string(data[4:8]) != "ftyp" {
		return false
	}
	size := binary.BigEndian.Uint32(data)
	if size < 16 || size%4 != 0 || size > uint32(len(data)) {
		return false
	}
	// ISO Base Media files need not list mp41/mp42 as a compatible brand.
	switch string(data[8:12]) {
	case "isom", "iso2", "iso3", "iso4", "iso5", "iso6", "avc1", "M4V ", "dash":
		return true
	}
	return http.DetectContentType(data) == "video/mp4"
}

func (h *Handler) deleteVideoFile(c *gin.Context) {
	owner := requestAPIKeyID(c)
	if owner <= 0 {
		ErrorToGinResponse(c, ErrInvalidAPIKey())
		return
	}
	id := c.Param("file_id")
	if !h.videoFiles.remove(owner, id) {
		c.JSON(http.StatusNotFound, ErrBadRequest("File not found.").ToGinH())
		return
	}
	c.JSON(http.StatusOK, gin.H{"object": "file", "id": id, "deleted": true})
}
