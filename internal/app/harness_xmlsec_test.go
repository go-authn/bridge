package app

import (
	"errors"
	"strings"
	"testing"
)

// The judge skips only on xmlsec1's "key is not found"; every other failure is
// fatal and keeps stderr.
func TestClassifyXmlsec(t *testing.T) {
	exit1 := errors.New("exit status 1")

	body, notFound, fatal := classifyXmlsec("<?xml version=\"1.0\"?>\n<a/>\n", "", nil)
	if body != "<a/>" || notFound || fatal != nil {
		t.Fatalf("success: %q %v %v", body, notFound, fatal)
	}

	body, notFound, fatal = classifyXmlsec("", "func=xmlSecKeysMngrGetKey:error=45:key is not found\nError: failed", exit1)
	if body != "" || !notFound || fatal != nil {
		t.Fatalf("key is not found: %q %v %v", body, notFound, fatal)
	}

	body, notFound, fatal = classifyXmlsec("", "Error: unable to open template\n", exit1)
	if body != "" || notFound || fatal == nil {
		t.Fatalf("other failure: %q %v %v", body, notFound, fatal)
	}
	if !strings.Contains(fatal.Error(), "unable to open template") || !errors.Is(fatal, exit1) {
		t.Fatalf("fatal lost stderr or the cause: %v", fatal)
	}
}
