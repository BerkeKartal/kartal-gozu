package posture

import (
	"encoding/json"
	"testing"
)

// A CronJob run by hand is the CronJob: what was found there, or accepted,
// is not another finding for each run.
func TestJobsOfACronJob(t *testing.T) {
	for job, want := range map[string]string{
		"backup-29440380": "CronJob/backup", "backup-manual-t7k2mx": "CronJob/backup", "backup-manual-": "Job/backup-manual-",
		"backup-old-29440380": "Job/backup-old-29440380", "backup-manual-Restore.1": "Job/backup-manual-Restore.1", "migrate": "Job/migrate",
	} {
		m := meta(t, `{"name":"x","namespace":"shop","ownerReferences":[{"kind":"Job","name":"`+job+`","controller":true}]}`)
		if got := workloadOf(m, []string{"backup", "mail"}); got != want {
			t.Errorf("%s: %s, want %s", job, got, want)
		}
	}
}

func meta(t *testing.T, text string) (m Meta) {
	t.Helper()
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatal(err)
	}
	return m
}
