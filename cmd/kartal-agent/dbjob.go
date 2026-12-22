package main

import "github.com/BerkeKartal/kartal-gozu/internal/backup"

// terminationLog is where a container leaves its last word for its pod's
// status.
const terminationLog = "/dev/termination-log"

// databaseJob is the part of a database's backup (db-upload) or of trying
// a restore of one (db-download) that the agent's own image does.
func databaseJob(what string) int {
	j, err := backup.FromEnv()
	var r backup.Report
	if err == nil {
		if what == "db-upload" {
			r, err = j.Upload()
		} else {
			r, err = j.Download()
		}
	}
	return backup.Finish(what, terminationLog, r, err)
}
