package aws

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// session is a credentials cache that does not settle for a session that has ended.
//
// The SDK's cache renews a session ahead of its end, and answers a renewal that failed with the
// session it holds: right while that one is good, but it does so once it has ended too, and then
// asks for no other for a minute or more. The session of a role it assumes lasts as long as the
// default interval between two passes, so STS failing for a moment as a pass began cost all of it,
// and the error named an expired token, not what had failed. When STS refuses a renewal, the cache
// answers with the refusal for some seconds, even while the session it holds is good.
//
// Here the last one given out stays in use while it is good, unless AWS refused it. After that the
// cache is emptied and asked once more: it gets a session or says why there is none. The session it
// gets is used even if it looks over: this machine's clock may be ahead of AWS's.
type session struct {
	*aws.CredentialsCache
	last *atomic.Pointer[aws.Credentials] // the last one given out, until AWS refuses it
}

// sessionOf makes the SDK's cache a session. What is no cache is left as it is, and so are an EC2
// instance's own credentials: the SDK counts them as ended an hour after it got them, AWS takes
// them for longer, and the SDK goes on with them where the metadata service gives no others.
func sessionOf(p aws.CredentialsProvider) aws.CredentialsProvider {
	cache, ok := p.(*aws.CredentialsCache)
	if !ok || cache.IsCredentialsProvider(&ec2rolecreds.Provider{}) {
		return p
	}
	return session{cache, new(atomic.Pointer[aws.Credentials])}
}

// good says whether a call can be signed with c. A session in its last second counts as over: it
// could end before AWS reads the call.
func good(c *aws.Credentials) bool {
	return c != nil && c.HasKeys() && (!c.CanExpire || time.Until(c.Expires) > time.Second)
}

// Retrieve is what every call signs with.
func (s session) Retrieve(ctx context.Context) (aws.Credentials, error) {
	c, err := s.CredentialsCache.Retrieve(ctx)
	if err != nil || !good(&c) {
		if last := s.last.Load(); good(last) {
			return *last, nil // the cache holds it too, and asks for another in some seconds
		}
		s.Invalidate()
		if c, err = s.CredentialsCache.Retrieve(ctx); err != nil {
			return aws.Credentials{}, err
		}
	}
	s.last.Store(&c)
	return c, nil
}

// InvalidateCredentials is how the SDK says that AWS refused c as expired.
func (s session) InvalidateCredentials(c aws.Credentials) {
	if last := s.last.Load(); last != nil && last.AccessKeyID == c.AccessKeyID {
		s.last.Store(nil)
	}
	s.CredentialsCache.InvalidateCredentials(c)
}

// roleToRead signs with the role an account is read with. The engine can have that role already: a
// pod on EKS, a task and an instance are given one, and a list of roles names it to have its own
// account read beside the others. AWS refuses a role a session of itself, unless the role's trust
// policy says otherwise. Refused, the engine asks who it is, and reads with the credentials it has
// if they are that role's.
type roleToRead struct {
	arn             string
	assumed, engine aws.CredentialsProvider
	sts             stsAPI               // signs as the engine
	already         atomic.Pointer[bool] // whether the engine has the role, once STS said who it is
}

// Retrieve is what every call signs with.
func (r *roleToRead) Retrieve(ctx context.Context) (aws.Credentials, error) {
	if has := r.already.Load(); has != nil && *has {
		return r.engine.Retrieve(ctx)
	}
	c, err := r.assumed.Retrieve(ctx)
	var said interface{ ErrorCode() string }
	if errors.As(err, &said) && said.ErrorCode() == "AccessDenied" && r.isAlready(ctx) {
		return r.engine.Retrieve(ctx)
	}
	return c, err
}

// isAlready asks STS who the engine is, until it answers.
func (r *roleToRead) isAlready(ctx context.Context) bool {
	if has := r.already.Load(); has != nil {
		return *has
	}
	ctx, cancel := context.WithTimeout(ctx, accountTimeout)
	defer cancel()
	who, err := r.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return false
	}
	has := isSessionOf(aws.ToString(who.Arn), r.arn)
	r.already.Store(&has)
	return has
}

// isSessionOf reports whether who, as STS names it, is a session of the role: that is what
// arn:aws:sts::111111111111:assumed-role/reader/x is of arn:aws:iam::111111111111:role/a/path/reader.
// STS leaves the path out, and an account has one role of a name, whatever its path.
func isSessionOf(who, role string) bool {
	account, name, _ := strings.Cut(role, ":role/")
	name = name[strings.LastIndex(name, "/")+1:]
	return strings.HasPrefix(who, strings.Replace(account, ":iam:", ":sts:", 1)+":assumed-role/"+name+"/")
}

// InvalidateCredentials is how the SDK says that AWS refused c as expired. Each session knows its
// own.
func (r *roleToRead) InvalidateCredentials(c aws.Credentials) {
	for _, p := range []aws.CredentialsProvider{r.assumed, r.engine} {
		if s, ok := p.(interface{ InvalidateCredentials(aws.Credentials) }); ok {
			s.InvalidateCredentials(c)
		}
	}
}
