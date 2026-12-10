//go:build race

package secrets

// raceOn says the race detector is on, which makes searching ten times
// slower: the tests that search much search less.
const raceOn = true
