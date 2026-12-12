// Package store 封装 GinkgoID 的全部 SQLite 持久化操作，不包含业务规则。
//
// 把 Service 的数据操作落实为 SQLite 的查询和条件写入。
// 事务把若干操作组成一个提交单元，约束和受影响行数给调用者提供最后一道一致性检查。
package store
