package tetragon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/kube"
)

const maxPodCacheEntries = 4096

// Resolver resolves a Kubernetes pod to a kernel-attested SPIFFE identity.
type Resolver interface {
	Resolve(ctx context.Context, namespace, podName, podUID string) (*identity.Attestation, bool)
}

// ResolverFunc adapts a function to Resolver.
type ResolverFunc func(ctx context.Context, namespace, podName, podUID string) (*identity.Attestation, bool)

func (f ResolverFunc) Resolve(ctx context.Context, namespace, podName, podUID string) (*identity.Attestation, bool) {
	return f(ctx, namespace, podName, podUID)
}

// PodResolver resolves (namespace, podName, podUID) -> ServiceAccount via the
// Kubernetes API server using pkg/kube, caching results by pod UID so steady
// kernel event streams perform zero network lookups after the first event per pod.
type PodResolver struct {
	api         *kube.Client
	trustDomain string

	mu    sync.RWMutex
	cache map[string]*identity.Attestation
}

func NewPodResolver(api *kube.Client, trustDomain string) *PodResolver {
	if trustDomain == "" {
		trustDomain = "cluster.local"
	}
	return &PodResolver{
		api:         api,
		trustDomain: trustDomain,
		cache:       map[string]*identity.Attestation{},
	}
}

func (r *PodResolver) Resolve(ctx context.Context, namespace, podName, podUID string) (*identity.Attestation, bool) {
	if r == nil || r.api == nil || namespace == "" || podName == "" {
		return nil, false
	}
	if podUID != "" {
		r.mu.RLock()
		att, ok := r.cache[podUID]
		r.mu.RUnlock()
		if ok {
			return att, true
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	endpoint := r.api.Base + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(podName)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false
	}
	resp, err := r.api.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}

	var podDoc struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
		Spec struct {
			ServiceAccountName string `json:"serviceAccountName"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&podDoc); err != nil {
		return nil, false
	}
	// Guard against pod-name reuse: if Tetragon gave a pod UID and apiserver
	// now serves a different UID under that name, refuse to misattribute.
	if podUID != "" && podDoc.Metadata.UID != "" && podDoc.Metadata.UID != podUID {
		return nil, false
	}
	sa := podDoc.Spec.ServiceAccountName
	if sa == "" {
		sa = "default"
	}
	principal := "spiffe://" + r.trustDomain + "/ns/" + namespace + "/sa/" + sa
	att, ok := (identity.TetragonAttester{}).Attest(principal)
	if !ok {
		return nil, false
	}

	if podUID != "" {
		r.mu.Lock()
		if len(r.cache) >= maxPodCacheEntries {
			// ponytail: simple reset cap bounded at 4096 pods per node; upgrade
			// to an LRU list only if nodes exceed thousands of concurrent pods.
			clear(r.cache)
		}
		r.cache[podUID] = att
		r.mu.Unlock()
	}
	return att, true
}
