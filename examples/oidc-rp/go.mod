module github.com/lushi78778/GinkgoID/examples/oidc-rp

go 1.26.0

require (
	github.com/coreos/go-oidc/v3 v3.22.0
	github.com/lushi78778/GinkgoID v0.0.0
	golang.org/x/oauth2 v0.38.0
	modernc.org/sqlite v1.38.0
)

require github.com/go-jose/go-jose/v4 v4.1.8

require (
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/ncruces/go-strftime v0.1.9 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/exp v0.0.0-20250408133849-7e4ce0ab07d0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	modernc.org/libc v1.65.10 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.11.0 // indirect
)

replace github.com/lushi78778/GinkgoID => ../..
