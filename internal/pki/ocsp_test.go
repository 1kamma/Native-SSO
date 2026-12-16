package pki

import (
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

type OCSPResult = ocsp.Response

// askOCSP builds a request for serial as issued by asker and has responder answer it.
func askOCSP(t *testing.T, responder, asker *CA, serial *big.Int, lookup func(*big.Int) Status) *OCSPResult {
	t.Helper()
	// CreateRequest needs a certificate for the serial; fabricate one carrying the serial
	req, err := ocsp.CreateRequest(fakeCert(serial, asker), asker.Cert, nil)
	if err != nil { t.Fatal(err) }
	der, err := OCSPResponse(responder, req, lookup, time.Now())
	if err != nil { t.Fatal(err) }
	resp, err := ParseOCSPResponse(der, responder.Cert)
	if err != nil { t.Fatalf("response: %v", err) }
	return resp
}

func TestOCSPRefusesForeignIssuer(t *testing.T) {
	root := mustCA(t, "Root", nil, 365, -1, AlgoP256)
	other := mustCA(t, "Other", nil, 365, -1, AlgoP256)
	req, _ := ocsp.CreateRequest(fakeCert(big.NewInt(5), other), other.Cert, nil)
	der, err := OCSPResponse(root, req, func(*big.Int) Status { return Status{Known: true} }, time.Now())
	if err != nil { t.Fatal(err) }
	if string(der) != string(ocsp.UnauthorizedErrorResponse) { t.Error("answered for a certificate of another CA") }
	der, _ = OCSPResponse(root, []byte("junk"), func(*big.Int) Status { return Status{} }, time.Now())
	if string(der) != string(ocsp.MalformedRequestErrorResponse) { t.Error("junk was not reported as malformed") }
}
