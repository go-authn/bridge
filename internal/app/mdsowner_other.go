// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix

package app

// mdsDirProblem: no owner to compare on this platform (the service runs on unix).
func mdsDirProblem(dir string, uid int) string { return "" }
