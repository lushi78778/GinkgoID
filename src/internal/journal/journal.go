package journal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// Journal 封装独立处置日志文件的排他追加与读取操作，见技术文档 §14.3。
type Journal struct {
	path string
}

// Open 校验独立处置日志的绝对路径并返回 Journal 实例。
func Open(path string) (*Journal, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("处置日志路径必须为非空绝对路径")
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("检查处置日志目录: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("处置日志父路径不是目录")
	}
	return &Journal{path: path}, nil
}

// Append 在排他 flock 保护下追加单行 JSONL 处置记录，并同步刷盘文件与父目录。
func (j *Journal) Append(ctx context.Context, entry model.PrivacyJournalEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if entry.ActionID == "" || entry.Action == "" || entry.Status == "" {
		return errors.New("处置记录缺少必要字段")
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("序列化处置记录: %w", err)
	}
	line = append(line, '\n')

	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("打开处置日志: %w", err)
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("获取处置日志排他锁: %w", err)
	}
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("写入处置记录: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("刷盘处置日志: %w", err)
	}
	if err := syncDir(filepath.Dir(j.path)); err != nil {
		return fmt.Errorf("刷盘处置日志目录: %w", err)
	}
	return nil
}

// ReadAll 在共享 flock 下按写入顺序读取全部处置记录，日志缺失时返回错误。
func (j *Journal) ReadAll(ctx context.Context) ([]model.PrivacyJournalEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(j.path)
	if err != nil {
		return nil, fmt.Errorf("读取处置日志: %w", err)
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		return nil, fmt.Errorf("获取处置日志共享锁: %w", err)
	}

	data, err := os.ReadFile(j.path)
	if err != nil {
		return nil, fmt.Errorf("读取处置日志内容: %w", err)
	}
	hasTrailingNewline := len(data) == 0 || data[len(data)-1] == '\n'
	rawLines := strings.Split(string(data), "\n")
	var entries []model.PrivacyJournalEntry
	for idx, rawLine := range rawLines {
		lineNo := idx + 1
		text := strings.TrimSpace(rawLine)
		if text == "" {
			continue
		}
		var entry model.PrivacyJournalEntry
		if err := json.Unmarshal([]byte(text), &entry); err != nil {
			// 仅忽略文件末尾缺少换行符的不完整崩溃写入残片；完整行损坏仍直接报错。
			if idx == len(rawLines)-1 && !hasTrailingNewline {
				break
			}
			return nil, fmt.Errorf("解析处置日志第 %d 行: %w", lineNo, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// Pending 返回所有已写入 pending 但尚未有对应 completed 状态的待重放处置记录。
func (j *Journal) Pending(ctx context.Context) ([]model.PrivacyJournalEntry, error) {
	entries, err := j.ReadAll(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	completed := make(map[string]struct{})
	for _, e := range entries {
		if e.Status == "completed" {
			completed[e.ActionID] = struct{}{}
		}
	}
	var pending []model.PrivacyJournalEntry
	seenPending := make(map[string]struct{})
	for _, e := range entries {
		if e.Status != "pending" {
			continue
		}
		if _, done := completed[e.ActionID]; done {
			continue
		}
		if _, dup := seenPending[e.ActionID]; dup {
			continue
		}
		seenPending[e.ActionID] = struct{}{}
		pending = append(pending, e)
	}
	return pending, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() {
		_ = d.Close()
	}()
	return d.Sync()
}
