// Package journal 实现独立隐私处置日志的跨进程 flock 互斥、追加式 JSONL 写入、fsync 与待重放记录读取。
//
// 业务库可能被恢复到历史时间，独立日志记录仍要履行的处置。
// 这里保证文件级互斥与持久化，处置语义由服务层解释。
package journal
