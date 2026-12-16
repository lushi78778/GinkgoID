package model

import "errors"

// JournalActions 统一启动、诊断与快照恢复对日志的解释。同一尝试不得出现相互冲突的终态。
// 旧版本允许单独的 completed 记录。aborted 只接受有匹配待办的管理员交接或账号删除。
func JournalActions(entries []PrivacyJournalEntry) ([]PrivacyJournalEntry, error) {
	actions := make([]PrivacyJournalEntry, 0, len(entries))
	indices := make(map[string]int)
	for _, e := range entries {
		i, seen := indices[e.ActionID]
		if e.ActionID == "" || e.Action == "" || (e.Status != "pending" && e.Status != "completed" && !(e.Status == "aborted" && (e.Action == "admin_transfer" || e.Action == "user_delete") && seen)) {
			return nil, errors.New("处置日志包含无效的动作编号或状态")
		}
		if !seen {
			indices[e.ActionID] = len(actions)
			actions = append(actions, e)
			continue
		}
		prior := actions[i]
		status := prior.Status
		prior.Status = e.Status
		if prior != e || (status != "pending" && e.Status != "pending" && status != e.Status) {
			return nil, errors.New("处置日志的同一动作存在不同内容或冲突终态")
		}
		if e.Status != "pending" {
			actions[i] = e
		}
	}
	return actions, nil
}
