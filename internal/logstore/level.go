package logstore

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Level is how bad a line says things are.
type Level uint8

const (
	LevelUnknown Level = iota
	LevelDebug
	LevelInfo
	LevelWarn
	LevelError
	numLevels
)

var levelNames = [numLevels]string{"", "debug", "info", "warn", "error"}

func (l Level) String() string {
	if l < numLevels {
		return levelNames[l]
	}
	return ""
}

func (l Level) MarshalJSON() ([]byte, error) { return json.Marshal(l.String()) }

func (l *Level) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*l, _ = ParseLevel(s)
	return nil
}

// ParseLevel reads a level by any of the names loggers give it.
func ParseLevel(s string) (Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "error", "err", "fatal", "critical", "crit", "panic", "emerg", "emergency", "alert", "severe", "e", "f":
		return LevelError, true
	case "warn", "warning", "w":
		return LevelWarn, true
	case "info", "information", "informational", "notice", "i":
		return LevelInfo, true
	case "debug", "trace", "verbose", "fine", "finer", "finest", "d", "t":
		return LevelDebug, true
	}
	return LevelUnknown, false
}

// levelWord finds a level written in a line, such as "2026-11-29 10:00:00
// ERROR [app] ..." or "level=warn": the first of the words near its start.
var levelWord = regexp.MustCompile(`(?i)(?:^|[\s\[|(<:=,"])(FATAL|PANIC|CRIT(?:ICAL)?|SEVERE|ERROR|ERR|WARN(?:ING)?|INFO|NOTICE|DEBUG|TRACE)(?:$|[\s\]|)>:,"])`)

// dotnet is how .NET's console logger starts a line: "fail: " for an error,
// and no other word for it.
var dotnet = regexp.MustCompile(`^(trce|dbug|info|warn|fail|crit): `)

var dotnetLevels = map[string]Level{"trce": LevelDebug, "dbug": LevelDebug, "info": LevelInfo, "warn": LevelWarn, "fail": LevelError, "crit": LevelError}

// colours are the escapes some loggers colour the level with.
var colours = regexp.MustCompile("\x1b\\[[0-9;]*m")

// klog is how Kubernetes' components start a line: I1129 10:00:00.000000.
var klog = regexp.MustCompile(`^([IWEF])\d{4} \d{2}:\d{2}:\d{2}\.\d+ `)

// jsonLevel finds the level field of a structured line, nested or not,
// without reading the whole line as JSON: there are many lines.
var jsonLevel = regexp.MustCompile(`(?i)"(?:level|lvl|severity|log\.level|loglevel|levelname|@l)"\s*:\s*(?:"([a-z]{1,12})"|(\d{1,2})\s*[,}])`)

// numbered are the levels that some loggers write as numbers: syslog's, as
// GELF has them, and those of Node's pino and bunyan.
var numbered = map[string]Level{"0": LevelError, "1": LevelError, "2": LevelError, "3": LevelError, "4": LevelWarn, "5": LevelInfo, "6": LevelInfo, "7": LevelDebug,
	"10": LevelDebug, "20": LevelDebug, "30": LevelInfo, "40": LevelWarn, "50": LevelError, "60": LevelError}

// noTrouble are fields of a structured line named as a level is that say
// there is nothing: "error":null is no error.
var noTrouble = regexp.MustCompile(`(?i)"(?:fatal|panic|critical|error|err|warn|warning|info|notice|debug|trace)"\s*:\s*(?:null|""|false|0|\{\s*\}|\[\s*\])\s*[,}]`)

// DetectLevel finds the level of a line: a structured line's level field,
// or the first level word in its first 200 characters.
func DetectLevel(text string) Level {
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "{") {
		head := t
		if len(head) > 2000 {
			head = head[:2000]
		}
		if m := jsonLevel.FindStringSubmatch(head); m != nil {
			if l, ok := ParseLevel(m[1]); ok {
				return l
			}
			if l, ok := numbered[m[2]]; ok {
				return l
			}
		}
		t = noTrouble.ReplaceAllString(head, "")
	}
	if m := klog.FindStringSubmatch(t); m != nil {
		return map[string]Level{"I": LevelInfo, "W": LevelWarn, "E": LevelError, "F": LevelError}[m[1]]
	}
	head := t
	if len(head) > 200 {
		head = head[:200]
	}
	if strings.IndexByte(head, 0x1b) >= 0 {
		head = colours.ReplaceAllString(head, "")
	}
	if m := dotnet.FindStringSubmatch(head); m != nil {
		return dotnetLevels[m[1]]
	}
	if m := levelWord.FindStringSubmatch(head); m != nil {
		l, _ := ParseLevel(strings.ToLower(m[1]))
		return l
	}
	return LevelUnknown
}
