package broker

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mbriggs/hallpass/internal/awssts"
	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/keys"
	"github.com/mbriggs/hallpass/internal/wire"
)

func TestAWSCredMintCacheCoalesceRefreshAndAudit(t *testing.T) {
	var calls atomic.Int32
	var nowMu sync.Mutex
	curNow := time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}

	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		ns := strconv.Itoa(int(n))
		// Brief pause so concurrent callers coalesce on the in-flight mint.
		time.Sleep(30 * time.Millisecond)
		exp := getNow().Add(15 * time.Minute).Format(time.RFC3339)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::664145044548:assumed-role/gs-agent-diagnostics/mint-`+ns+`</Arn>
    </AssumedRoleUser>
    <Credentials>
      <AccessKeyId>ASIAEXAMPLEKEY00000`+ns+`</AccessKeyId>
      <SecretAccessKey>TempSecretValue0000`+ns+`</SecretAccessKey>
      <SessionToken>SessionTokValue0000`+ns+`</SessionToken>
      <Expiration>`+exp+`</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>`)
	}))
	defer stsSrv.Close()

	// Seal a source key into a temp dir and load via LoadCreds.
	secretDir := t.TempDir()
	secretPath := filepath.Join(secretDir, "aws-diag.key")
	rawSrc, err := awssts.MarshalSourceCreds(awssts.SourceCreds{
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: []byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Seal("file", secretPath, rawSrc); err != nil {
		t.Fatal(err)
	}

	uid := uint32(os.Getuid())
	cfg := &config.Config{
		UIDs:   []uint32{uid},
		STSURL: stsSrv.URL,
		AWS: []config.AWSProfile{{
			Name:     "agent-diagnostics",
			RoleARN:  "arn:aws:iam::664145044548:role/gs-agent-diagnostics",
			Region:   "us-east-1",
			Duration: "15m",
			Secret:   "file:" + secretPath,
		}},
	}
	creds := LoadCreds(cfg)
	if len(creds.Problems) != 0 {
		t.Fatalf("LoadCreds problems: %v", creds.Problems)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srv, err := NewServer(Options{
		Config: cfg,
		Creds:  creds,
		Log:    logger,
		HTTP:   stsSrv.Client(),
	})
	creds.Close() // Server must keep its own cloned copy.
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.now = getNow

	// Short /tmp socket dir for macOS sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "hp-aws-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "hallpass.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()

	ask := func(req wire.Request) wire.Response {
		t.Helper()
		req.Version = wire.ProtocolVersion
		c, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		if err := json.NewEncoder(c).Encode(req); err != nil {
			t.Fatalf("encode: %v", err)
		}
		var resp wire.Response
		if err := json.NewDecoder(c).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp
	}

	// 4 concurrent requests coalesce into 1 STS AssumeRole call.
	var wg sync.WaitGroup
	resps := make([]wire.Response, 4)
	for i := range 4 {
		wg.Go(func() {
			resps[i] = ask(wire.Request{Op: "aws-cred", Profile: "agent-diagnostics"})
		})
	}
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced STS call, got %d", got)
	}
	for i, r := range resps {
		if r.Error != "" || r.AWSCred == nil || r.AWSCred.AccessKeyID != "ASIAEXAMPLEKEY000001" {
			t.Fatalf("resp[%d] = %+v", i, r)
		}
		if !strings.HasPrefix(r.AWSCred.RoleSessionName, "hallpass-") {
			t.Fatalf("resp[%d] bad RoleSessionName = %q", i, r.AWSCred.RoleSessionName)
		}
	}

	// Advance clock by 11 minutes -> within 5-minute refresh margin -> triggers fresh mint.
	nowMu.Lock()
	curNow = curNow.Add(11 * time.Minute)
	nowMu.Unlock()
	r2 := ask(wire.Request{Op: "aws-cred", Profile: "agent-diagnostics"})
	if r2.Error != "" || r2.AWSCred == nil || r2.AWSCred.AccessKeyID != "ASIAEXAMPLEKEY000002" {
		t.Fatalf("expected refreshed token #2, got %+v", r2)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 STS calls after margin expiry, got %d", calls.Load())
	}

	// Status --check confirms AWS AssumeRole live (call #3) without replacing the cached agent session.
	stResp := ask(wire.Request{Op: "status", Check: true})
	if stResp.Error != "" || stResp.Status == nil || len(stResp.Status.AWS) != 1 {
		t.Fatalf("status response = %+v", stResp)
	}
	if stResp.Status.AWS[0].CheckError != "" || !strings.Contains(stResp.Status.AWS[0].AssumedARN, "gs-agent-diagnostics") {
		t.Fatalf("status aws check = %+v", stResp.Status.AWS[0])
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 STS calls after status --check, got %d", calls.Load())
	}
	r3 := ask(wire.Request{Op: "aws-cred", Profile: "agent-diagnostics"})
	if r3.Error != "" || r3.AWSCred == nil || r3.AWSCred.AccessKeyID != "ASIAEXAMPLEKEY000002" {
		t.Fatalf("expected cached token #2 after status --check, got %+v", r3)
	}

	// Unknown and invalid profile names are refused cleanly.
	if r := ask(wire.Request{Op: "aws-cred", Profile: "nope"}); r.Error == "" {
		t.Fatal("expected error for unknown profile")
	}
	if r := ask(wire.Request{Op: "aws-cred", Profile: "../evil"}); r.Error == "" {
		t.Fatal("expected error for invalid profile name")
	}

	// Audit log must record mints and NEVER contain any secret key or session token.
	logged := logBuf.String()
	if !strings.Contains(logged, `"msg":"minted"`) || !strings.Contains(logged, `"profile":"agent-diagnostics"`) {
		t.Fatalf("missing minted audit entry in log:\n%s", logged)
	}
	for _, secret := range []string{"wJalrXUtnFEMI", "TempSecretValue", "SessionTokValue", "ASIAEXAMPLEKEY"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("audit log leaked credential material %q:\n%s", secret, logged)
		}
	}
}
