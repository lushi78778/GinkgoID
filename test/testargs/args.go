// Package testargs 统一 OP 和 Demo 的测试参数与包选择。
package testargs

import "strings"

// WithPackages 保留测试参数，为未指定包的调用补上默认包，并保留 -args 之后的原始参数。
func WithPackages(args []string, module, defaultPackage string) []string {
	var flags, packages, binaryArgs []string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "-args" || arg == "--args" || arg == "--" {
			binaryArgs = append([]string{"-args"}, args...)
			break
		}
		if arg == "." || arg == ".." || strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") ||
			arg == module || strings.HasPrefix(arg, module+"/") {
			packages = append(packages, arg)
			continue
		}
		flags = append(flags, arg)
		if len(args) > 0 && takesValue(arg) {
			flags = append(flags, args[0])
			args = args[1:]
		}
	}
	if len(packages) == 0 {
		packages = []string{defaultPackage}
	}
	return append(append(flags, packages...), binaryArgs...)
}

func takesValue(arg string) bool {
	if !strings.HasPrefix(arg, "-") {
		return false
	}
	name := strings.TrimPrefix(strings.TrimLeft(arg, "-"), "test.")
	switch name {
	case "run", "skip", "bench", "benchtime", "count", "covermode", "coverpkg", "cpu", "fuzz", "fuzztime",
		"fuzzminimizetime", "list", "outputdir", "parallel", "shuffle", "timeout", "vet", "blockprofile",
		"blockprofilerate", "coverprofile", "cpuprofile", "memprofile", "memprofilerate", "mutexprofile",
		"mutexprofilefraction", "trace", "o", "exec", "asmflags", "buildmode", "compiler", "gcflags", "gccgoflags",
		"installsuffix", "ldflags", "mod", "modfile", "overlay", "p", "pkgdir", "tags", "toolexec", "pgo":
		return true
	}
	return false
}
