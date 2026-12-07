//go:build !race

package terraform

// raceEnabled is whether the tests run under the race detector (race_on_test.go).
const raceEnabled = false
