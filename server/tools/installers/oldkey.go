//go:build !relsigtest

package main

// oldKey is the public half of the key that signs the old part of the feed, for
// apps before 0.7.40. Nothing else of ours needs it any more.
const oldKey = "Xg9Cf8ERjAp2RSo5w+B1Dlm4YofHXSblYMiYQaBUn4c="
