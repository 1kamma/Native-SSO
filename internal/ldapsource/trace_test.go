package ldapsource

import (
	"strings"
	"sync"
	"testing"

	ldap "github.com/go-ldap/ldap/v3"

	"nativesso/internal/debugtrace"
	"nativesso/internal/domain"
	"nativesso/internal/testldap"
)

type recorder struct {
	mu     sync.Mutex
	active bool
	events []string
}

func (r *recorder) DebugActive(category, subject string) bool {
	return r.active && category == "source" && subject == "src-1"
}
func (r *recorder) DebugRecord(category, subject, event, outcome, detail string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event+"|"+outcome+"|"+detail)
}
func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.events, "\n----\n")
}

func tracedSource(t *testing.T) domain.LDAPSource {
	t.Helper()
	server := testldap.Start(t, nil)
	server.Add("cn=reader,dc=example,dc=com", map[string][]string{"userPassword": {"READER-PASSWORD"}}, false)
	server.Add("uid=ann,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"ann"}, "mail": {"ann@example.com"}, "cn": {"Ann Example"}, "userPassword": {"ANN-PASSWORD"}}, false)
	server.Add("cn=staff,ou=groups,dc=example,dc=com", map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"staff"}, "member": {"uid=ann,ou=users,dc=example,dc=com"}}, false)
	source := validSource()
	source.ID = "src-1"
	source.URL = server.URL
	source.BindDN = "cn=reader,dc=example,dc=com"
	source.BindPassword = "READER-PASSWORD"
	source.EmailAttr, source.DisplayNameAttr = "mail", "cn"
	return source
}

// While debugging is on for a source, a synchronization leaves the whole conversation in its trace: the connection,
// the bind, each search with its filter and the entries returned, and a summary. No password is in it.
func TestFetchLeavesATraceWithoutPasswords(t *testing.T) {
	sink := &recorder{active: true}
	debugtrace.Install(sink)
	t.Cleanup(func() { debugtrace.Install(nil) })
	source := tracedSource(t)
	snapshot, err := Fetch(source)
	if err != nil || len(snapshot.Users) != 1 {
		t.Fatalf("fetch: %v %v", snapshot, err)
	}
	trace := sink.all()
	for _, want := range []string{"LDAP connect|connected", "plain LDAP", "LDAP bind|ok", `Bind as "cn=reader,dc=example,dc=com", password [redacted]`, "LDAP search ou=users,dc=example,dc=com", "filter: (objectClass=inetOrgPerson)", "1 entries", "uid=ann,ou=users,dc=example,dc=com", "mail: ann@example.com", "LDAP fetch summary|1 users, 1 groups"} {
		if !strings.Contains(trace, want) {
			t.Errorf("the trace lacks %q:\n%s", want, trace)
		}
	}
	for _, secret := range []string{"READER-PASSWORD", "ANN-PASSWORD"} {
		if strings.Contains(trace, secret) {
			t.Errorf("%s is in the trace", secret)
		}
	}
}

// A credential attribute in an entry is replaced, binary values are summarised, long values are cut, and only the
// first entries of a large result are shown.
func TestDescribeEntriesRedactsAndSummarises(t *testing.T) {
	entry := ldap.NewEntry("uid=ann,ou=users,dc=example,dc=com", map[string][]string{
		"uid": {"ann"}, "userPassword": {"ANN-PASSWORD"}, "unicodePwd": {"ANN-AD-PASSWORD"}, "sambaNTPassword": {"HASH"},
		"jpegPhoto": {string([]byte{0xff, 0xd8, 0xff, 0x00, 0x01})}, "description": {strings.Repeat("x", 500)},
	})
	text := describeEntries([]*ldap.Entry{entry, entry, entry}, 2)
	for _, secret := range []string{"ANN-PASSWORD", "ANN-AD-PASSWORD", "HASH"} {
		if strings.Contains(text, secret) {
			t.Errorf("%s is shown:\n%s", secret, text)
		}
	}
	for _, want := range []string{"userPassword: [redacted]", "unicodePwd: [redacted]", "sambaNTPassword: [redacted]", "<binary, 5 bytes, starts ffd8ff0001>", "(500 characters)", "uid: ann", "… 1 more entries not shown"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q:\n%s", want, text)
		}
	}
}

// A failed bind is recorded with the directory's own result code and text, which the interface does not show to
// anyone without debugging on.
func TestTraceNamesTheFailureOfABind(t *testing.T) {
	sink := &recorder{active: true}
	debugtrace.Install(sink)
	t.Cleanup(func() { debugtrace.Install(nil) })
	source := tracedSource(t)
	source.BindPassword = "WRONG-PASSWORD"
	if _, err := Fetch(source); err == nil {
		t.Fatal("expected the bind to fail")
	}
	trace := sink.all()
	if !strings.Contains(trace, "LDAP bind|error: LDAP result 49") || strings.Contains(trace, "WRONG-PASSWORD") {
		t.Errorf("trace:\n%s", trace)
	}
}

// A connection that cannot be made is explained in the trace, with the exact error.
func TestTraceExplainsAConnectionThatFails(t *testing.T) {
	sink := &recorder{active: true}
	debugtrace.Install(sink)
	t.Cleanup(func() { debugtrace.Install(nil) })
	source := validSource()
	source.ID = "src-1"
	source.URL = "ldap://127.0.0.1:1"
	if _, err := Fetch(source); err == nil {
		t.Fatal("expected a failure")
	}
	trace := sink.all()
	if !strings.Contains(trace, "LDAP connect|error:") || !strings.Contains(trace, "refused") || !strings.Contains(trace, "mode: plain LDAP") {
		t.Errorf("trace:\n%s", trace)
	}
}

// Off: nothing is recorded and the behaviour is unchanged.
func TestNothingIsTracedWhileOff(t *testing.T) {
	sink := &recorder{active: false}
	debugtrace.Install(sink)
	t.Cleanup(func() { debugtrace.Install(nil) })
	if snapshot, err := Fetch(tracedSource(t)); err != nil || len(snapshot.Users) != 1 {
		t.Fatalf("fetch: %v %v", snapshot, err)
	}
	if len(sink.events) != 0 {
		t.Errorf("recorded while off: %v", sink.events)
	}
}
