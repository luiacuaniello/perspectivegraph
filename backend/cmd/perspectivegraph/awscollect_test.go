package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// A read that ran out of time names the option that gives it more.
func TestAWSCollectNamesItsTimeLimit(t *testing.T) {
	for name, value := range map[string]string{
		"AWS_ACCESS_KEY_ID": "key", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_PROFILE": "",
		"AWS_CONFIG_FILE": os.DevNull, "AWS_SHARED_CREDENTIALS_FILE": os.DevNull,
		"AWS_EC2_METADATA_DISABLED": "true", "AWS_ENDPOINT_URL": "http://127.0.0.1:9",
	} {
		t.Setenv(name, value)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	err = runAwsCollect([]string{"-region", "eu-west-1", "-timeout", "1ns", "-json"})
	os.Stderr = saved
	_ = w.Close()
	said, _ := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if want := "out of time after 1ns (raise -timeout)"; !strings.Contains(string(said), want) {
		t.Errorf("a read with no time left said %q, want %q", said, want)
	}
}
