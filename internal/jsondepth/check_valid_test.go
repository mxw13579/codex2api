package jsondepth

import (
	"math/rand"
	"strconv"
	"strings"
	"testing"
)

// assertCheckValidMatches：CheckValid 的状态必须与 Check、合法性必须与 ValidBytes 逐输入相同
// （在当前生效的上限下）。
func assertCheckValidMatches(t *testing.T, data []byte) {
	t.Helper()
	status, valid := CheckValid(data)
	if want := Check(data); status != want {
		t.Fatalf("CheckValid(%.120q) status=%v, Check=%v (limit %d, len %d)", data, status, want, MaxDepth(), len(data))
	}
	if want := ValidBytes(data); valid != want {
		t.Fatalf("CheckValid(%.120q) valid=%v, ValidBytes=%v (limit %d, len %d)", data, valid, want, MaxDepth(), len(data))
	}
	if valid && status != StatusOK {
		t.Fatalf("CheckValid(%.120q) valid with status %v", data, status)
	}
}

// checkValidCorpus 覆盖合法/非法/BOM/顶层非容器/深度边界，以及 Check 免扫快路径两侧的长度。
func checkValidCorpus() [][]byte {
	var out [][]byte
	for _, c := range validDiffCorpus {
		out = append(out, []byte(c), []byte("["+c+"]"), []byte(`{"k":`+c+`}`), []byte(" "+c+" "))
	}
	for _, s := range fuzzSeeds {
		out = append(out, []byte(s), amplify([]byte(s), nil))
	}
	for _, d := range []int{1, 2, 63, 64, 65, DefaultMaxDepth/2 - 1, DefaultMaxDepth / 2, DefaultMaxDepth/2 + 1, DefaultMaxDepth - 1, DefaultMaxDepth, DefaultMaxDepth + 1, DefaultMaxDepth + 2} {
		out = append(out,
			nestedArrays(d),
			nestedObjects(d),
			nestedMixed(d),
			[]byte(strings.Repeat("[", d)), // 未闭合：真实超深或合法前缀
			[]byte(`{"x":01,"m":`+strings.Repeat("[", d)),                 // 非法前缀后的开括号
			[]byte(`"s"`+strings.Repeat("{", d)),                          // 顶层非容器
			append([]byte("\xef\xbb\xbf"), nestedArrays(d)...),            // BOM
			[]byte(`{"a":`+strings.Repeat("[", d)+strings.Repeat("]", d)), // 缺右括号
		)
	}
	// 恰好落在默认上限字节数两侧的合法与非法输入。
	for _, n := range []int{DefaultMaxDepth - 1, DefaultMaxDepth, DefaultMaxDepth + 1} {
		filler := strings.Repeat("a", n-len(`{"k":""}`))
		out = append(out, []byte(`{"k":"`+filler+`"}`), []byte(`{"k":"`+filler+`"`+"}x"))
	}
	// 典型请求体与“背景”反例（深度检查放行、gjson.GetBytes 与 ForEach 结论不同）。
	out = append(out,
		[]byte(`{"model":"gpt-5.5","input":"hi"} "service_tier":"priority"`),
		[]byte(`{"model":"gpt-5","input":[`+strings.Repeat(`{"type":"message","content":"x"},`, 400)+`{"type":"message"}],"stream":true}`),
	)
	return out
}

func checkValidRandomInputs(rng *rand.Rand, n, maxLen int) [][]byte {
	alphabet := []byte("[]{}\",:\\ \t\n\r0123456789-+.eEtrufalsn/bu\x01\x7f\xc3\xef\xbb\xbfx")
	corpus := checkValidCorpus()
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		var data []byte
		if i%2 == 0 {
			data = make([]byte, rng.Intn(maxLen+1))
			for j := range data {
				data[j] = alphabet[rng.Intn(len(alphabet))]
			}
		} else {
			base := corpus[rng.Intn(len(corpus))]
			data = append([]byte{}, base...)
			for k := rng.Intn(3); k >= 0; k-- {
				pos := 0
				if len(data) > 0 {
					pos = rng.Intn(len(data) + 1)
				}
				switch rng.Intn(3) {
				case 0:
					data = append(data[:pos], append([]byte{alphabet[rng.Intn(len(alphabet))]}, data[pos:]...)...)
				case 1:
					if pos < len(data) {
						data = append(data[:pos], data[pos+1:]...)
					}
				case 2:
					if pos < len(data) {
						data[pos] = alphabet[rng.Intn(len(alphabet))]
					}
				}
			}
		}
		out = append(out, data)
	}
	return out
}

func TestCheckValidMatchesCheckAndValidBytes(t *testing.T) {
	corpus := checkValidCorpus()
	random := checkValidRandomInputs(rand.New(rand.NewSource(1205)), 20000, 48)
	run := func(t *testing.T) {
		t.Helper()
		for _, data := range corpus {
			assertCheckValidMatches(t, data)
		}
		for _, data := range random {
			assertCheckValidMatches(t, data)
		}
	}
	t.Run("default limit", func(t *testing.T) {
		run(t)
		// 默认上限下不超过 10000 字节的输入走 Check 的免扫快路径。
		for _, data := range corpus {
			if len(data) > DefaultMaxDepth {
				continue
			}
			if status, _ := CheckValid(data); status != StatusOK {
				t.Fatalf("input of %d bytes must pass like Check's fast path, got %v", len(data), status)
			}
		}
	})
	// 调小上限：快路径只覆盖更短的输入，其余走 scan 的状态。0 验证与 CheckLimit 相同的下限钳制；
	// 超过 MaxAllowedDepth 的上限验证快路径与 scan 钳制不一致时状态仍跟 Check。
	for _, limit := range []int{0, 1, 2, 3, 5, 8, 16, 64, 1000, MaxAllowedDepth + 1, 2 * MaxAllowedDepth} {
		t.Run("limit "+strconv.Itoa(limit), func(t *testing.T) {
			restore := SetMaxDepthForTesting(limit)
			defer restore()
			run(t)
		})
	}
}

// 上限超过 MaxAllowedDepth 时，不超过上限字节数但真实超过 MaxAllowedDepth 层的输入：
// Check 走快路径放行，ValidBytes 用钳过的上限判为超深，CheckValid 必须分别跟上两者。
func TestCheckValidOverLargeTestLimit(t *testing.T) {
	restore := SetMaxDepthForTesting(2 * MaxAllowedDepth)
	defer restore()
	data := []byte(strings.Repeat("[", MaxAllowedDepth+1))
	status, valid := CheckValid(data)
	if status != StatusOK || status != Check(data) {
		t.Fatalf("status=%v Check=%v", status, Check(data))
	}
	if valid || ValidBytes(data) {
		t.Fatalf("valid=%v ValidBytes=%v", valid, ValidBytes(data))
	}
}

// FuzzCheckValid：go test -run '^$' -fuzz '^FuzzCheckValid$' ./internal/jsondepth
// limit 选上限：0 用默认上限；其余映射到小上限、或超过 MaxAllowedDepth 的上限。
// amplify 把短单元放大成超过默认上限字节数的输入，覆盖快路径之外的状态。
func FuzzCheckValid(f *testing.F) {
	for _, c := range validDiffCorpus {
		f.Add([]byte(c), uint8(0), false)
	}
	for _, s := range fuzzSeeds {
		f.Add([]byte(s), uint8(3), true)
	}
	f.Add([]byte(`{"model":"gpt-5.5","input":"hi"} "service_tier":"priority"`), uint8(0), false)
	f.Add([]byte(strings.Repeat("[", 64)+strings.Repeat("]", 64)), uint8(200), false)
	f.Fuzz(func(t *testing.T, data []byte, limit uint8, amplified bool) {
		if amplified {
			if len(data) == 0 || len(data) > 16 {
				return
			}
			data = amplify(data, nil)
		}
		switch {
		case limit == 0:
		case limit < 200:
			defer SetMaxDepthForTesting(int(limit) - 1)() // 含 0，验证下限钳制
		default:
			defer SetMaxDepthForTesting(MaxAllowedDepth + int(limit))()
		}
		assertCheckValidMatches(t, data)
	})
}
