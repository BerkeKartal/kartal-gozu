package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
)

// A Job that has not ended tells its images: suspended, it has no pod that
// does. One that ended runs nothing any more.
func TestJobImages(t *testing.T) {
	spec := `"spec": {"suspend": true, "template": {"spec": {"containers": [{"image": "a:1"}], "initContainers": [{"image": "b:1"}]}}}`
	for status, want := range map[string]string{
		`{}`:            "a:1,b:1",
		`{"failed": 2}`: "a:1,b:1",
		`{"conditions": [{"type": "Suspended", "status": "True"}]}`: "a:1,b:1",
		`{"conditions": [{"type": "Complete", "status": "True"}]}`:  "",
		`{"conditions": [{"type": "Failed", "status": "True"}]}`:    "",
	} {
		var j kube.Job
		if err := json.Unmarshal([]byte(`{"metadata": {"name": "import"}, `+spec+`, "status": `+status+`}`), &j); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(toJob(j).Images, ","); got != want {
			t.Errorf("%s: %q, want %q", status, got, want)
		}
	}
}
