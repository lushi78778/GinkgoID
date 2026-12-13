// Package controller 实现 GinkgoID 的 HTTP 请求解析、Cookie 与 CSRF 校验、模板渲染与协议响应映射，不接触 SQL 或签名私钥。
//
// 每个路由的入口把 HTTP 请求转换为服务入参。
// 可从表单或 Cookie 的读取一路跟到页面、重定向或 JSON 响应。
package controller
