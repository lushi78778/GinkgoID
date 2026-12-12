// Package router 是 GinkgoID 全部 HTTP 方法与路径映射的唯一注册点，并挂载全局安全头、方法校验与请求限长中间件。
//
// 路由表是按端点读代码的入口。
// 沿 Handler 方法向下，可以找到参数、决策与持久化。
package router
