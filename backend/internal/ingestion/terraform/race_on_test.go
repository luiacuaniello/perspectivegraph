//go:build race

package terraform

// raceEnabled is whether the tests run under the race detector, which instruments every
// allocation: a test that compares what two readings allocate measures the detector too.
const raceEnabled = true
