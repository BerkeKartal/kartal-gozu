package api

import (
	"net/http"
	"net/url"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
)

// The buckets' tools tell the files' names and sizes, never what is in
// one: no file is read, shared or deleted through MCP.

func init() {
	mcpTools = append(mcpTools,
		tool{
			name: "list_buckets", title: "List S3 buckets", role: auth.Admin, module: ModuleBuckets, readOnly: true, repeat: true,
			doc: "The S3 buckets that admins look at, of the clusters you are an admin of: where each is, how many files it holds and how large they are together " +
				"(files, bytes, counted at; more: true when there are more than were counted; by: the service, such as MinIO, whose own count it is, which may be hours old), and the databases that are backed up to it (backups). found are the S3 services, such as MinIO, that run in those clusters, and how many of their buckets are here. No keys.",
			call: func(toolArgs) (string, string, any, error) { return http.MethodGet, "/api/v1/buckets", nil, nil },
		},
		tool{
			name: "bucket_files", title: "List a bucket's files", role: auth.Admin, module: ModuleBuckets, readOnly: true, repeat: true,
			doc: "The files and directories in a directory of a bucket, up to 500 at a time: names, sizes in bytes and when each was written. " +
				"next, when there is one, asks for the next page. What is in a file cannot be read here.",
			args: []toolArg{clusterArg(), {name: "bucket", typ: "string", doc: "The bucket's name or id, as list_buckets gives it.", required: true},
				{name: "dir", typ: "string", doc: "The directory, such as logs/2026/. The top when left out."},
				{name: "next", typ: "string", doc: "What the page before gave as next."}},
			call: func(a toolArgs) (string, string, any, error) {
				q := url.Values{}
				for _, k := range []string{"dir", "next"} {
					if v := a.str(k); v != "" {
						q.Set(k, v)
					}
				}
				path := clusterURL(a) + "/buckets/" + url.PathEscape(a.str("bucket")) + "/files"
				if len(q) > 0 {
					path += "?" + q.Encode()
				}
				return http.MethodGet, path, nil, nil
			},
		})
}
