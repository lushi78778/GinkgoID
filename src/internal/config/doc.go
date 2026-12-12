// Package config 负责 GinkgoID 的配置加载、启动参数校验和可信代理来源提取。
//
// 启动时把配置收敛为类型化的值。
// 处理请求时只按已确认的代理边界推导限流来源。
package config
