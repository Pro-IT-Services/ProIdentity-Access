//go:build !remote

package main

import (
	"github.com/jmoiron/sqlx"

	"proidentity/internal/api"
	"proidentity/internal/remotehook"
	"proidentity/internal/storagekey"
)

func remoteCommand([]string) (code int, known bool) { return 0, false }

func remoteHook(string, string, *sqlx.DB, *storagekey.Key) remotehook.Hook { return remotehook.Off{} }

func remoteCodes(*api.Server) remotehook.Codes { return nil }
