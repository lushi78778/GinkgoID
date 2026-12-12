// Package service 实现 GinkgoID 的业务与授权策略，通过 Store 读写持久化状态。
//
// Service 依赖 Store 的持久化操作，自己决定何时要开启事务。
// 这个分工让 HTTP 和命令行可以复用相同的账号或维护规则。
package service
