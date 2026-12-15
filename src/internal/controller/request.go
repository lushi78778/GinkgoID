package controller

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// singleHeader 只接受单个值。缺失、重复均不能作为有效凭据或媒体类型。
func singleHeader(r *http.Request, name string) string {
	values := r.Header.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func hasMediaType(r *http.Request, want string) bool {
	media, params, err := mime.ParseMediaType(singleHeader(r, "Content-Type"))
	charset, explicit := params["charset"]
	return err == nil && media == want && (!explicit || strings.EqualFold(charset, "utf-8"))
}

// 请求体最多读取一个字节。ReadFull 兼容首次 Read 返回零字节且未到 EOF 的请求体。
func emptyBody(r *http.Request) bool {
	if r.Body == nil {
		return true
	}
	var b [1]byte
	n, err := io.ReadFull(r.Body, b[:])
	return n == 0 && errors.Is(err, io.EOF)
}

// 表单和查询使用相同的单值约束，但不能合并两个来源的参数。
func singleValues(raw string) (map[string]string, error) {
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return nil, errors.New("参数编码非法")
	}
	out := make(map[string]string, len(vals))
	for key, list := range vals {
		if key == "" || len(list) != 1 || !utf8.ValidString(key) || !utf8.ValidString(list[0]) {
			return nil, errors.New("字段为空、重复或编码非法")
		}
		out[key] = list[0]
	}
	return out, nil
}

func parseSingleQuery(r *http.Request) (map[string]string, error) {
	return singleValues(r.URL.RawQuery)
}

func parseURLEncodedForm(w http.ResponseWriter, r *http.Request) (map[string]string, error) {
	if !hasMediaType(r, "application/x-www-form-urlencoded") {
		return nil, errUnsupportedMediaType
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		return nil, err
	}
	return singleValues(string(body))
}

// browserForm 只负责读取表单与统一格式错误，各用例仍按自己的上下文验证 CSRF。
func (h *Handler) browserForm(w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			status = http.StatusRequestEntityTooLarge
		case errors.Is(err, errUnsupportedMediaType):
			status = http.StatusUnsupportedMediaType
		}
		h.renderLocalError(w, status, "invalid_request", "表单格式非法")
		return nil, false
	}
	return form, true
}

// decodeStrictJSONObject 读取 JSON 对象（≤16 KiB），先扫描拒绝重复键，再用 DisallowUnknownFields 解码。
func decodeStrictJSONObject(w http.ResponseWriter, r *http.Request, dst any) error {
	if !hasMediaType(r, "application/json") {
		return errUnsupportedMediaType
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		return err
	}
	if !utf8.Valid(body) {
		return errors.New("JSON 必须使用 UTF-8")
	}
	if err := checkJSONObjectNoDuplicateKeys(body); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("JSON 包含额外顶层值")
	}
	return nil
}

var errUnsupportedMediaType = errors.New("unsupported media type")

func checkJSONObjectNoDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("请求体必须为 JSON 对象")
	}
	return scanObjectKeys(dec)
}

func scanObjectKeys(dec *json.Decoder) error {
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("JSON 对象键非法")
		}
		// 管理 API 字段均为小写 ASCII。禁止大小写别名，避免结构体解码时后一个值覆盖前一个。
		if key == "" || strings.Trim(key, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			return errors.New("JSON 字段名非法")
		}
		if _, dup := seen[key]; dup {
			return errors.New("JSON 键重复")
		}
		seen[key] = struct{}{}
		valTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := valTok.(json.Delim); ok {
			if err := skipComposite(dec, d); err != nil {
				return err
			}
		}
	}
	_, err := dec.Token() // 消费 '}'。
	return err
}

func skipComposite(dec *json.Decoder, open json.Delim) error {
	if open == '{' {
		return scanObjectKeys(dec)
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			if err := skipComposite(dec, d); err != nil {
				return err
			}
		}
	}
	_, err := dec.Token() // 消费 ']'。
	return err
}
