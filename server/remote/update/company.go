//go:build !relsigtest

package update

// Company is the name in the certificate of every program that we sign for Windows. The script and the service check it
// beside the signature. If it ever changes, a version that takes both has to come first.
const Company = "PRO IT SERVICES s.r.o."
