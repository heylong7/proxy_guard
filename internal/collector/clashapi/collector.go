package clashapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

const (
	OutageAlertThreshold = 30 * time.Second
	hourBucketLayout     = "2006-01-02T15"
)

type ConnectionsResponse struct {
	DownloadTotal int64        `json:"downloadTotal"`
	UploadTotal   int64        `json:"uploadTotal"`
	Connections   []Connection `json:"connections"`
}

type Connection struct {
	ID       string             `json:"id"`
	Upload   int64              `json:"upload"`
	Download int64              `json:"download"`
	Start    string             `json:"start,omitempty"`
	Chains   []string           `json:"chains"`
	Rule     string             `json:"rule,omitempty"`
	Metadata ConnectionMetadata `json:"metadata"`
}

type ConnectionMetadata struct {
	SourceIP        string `json:"sourceIP"`
	Type            string `json:"type"`
	Host            string `json:"host,omitempty"`
	DestinationIP   string `json:"destinationIP,omitempty"`
	DestinationPort string `json:"destinationPort,omitempty"`
	Network         string `json:"network,omitempty"`
}

type LiveConnectionFilter struct {
	User   string
	Source string
	Domain string
	Limit  int
}

type LiveConnection struct {
	ID              string
	Attribution     identity.Attribution
	Host            string
	DestinationIP   string
	DestinationPort string
	Network         string
	Upload          int64
	Download        int64
	Start           string
	Rule            string
}

type Client struct {
	baseURL    string
	secret     string
	httpClient *http.Client
}

func NewClient(controller, secret string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &Client{
		baseURL:    "http://" + controller,
		secret:     secret,
		httpClient: httpClient,
	}
}

func (c *Client) FetchConnections(ctx context.Context) (*ConnectionsResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/connections", nil)
	if err != nil {
		return nil, fmt.Errorf("build clash /connections request: %w", err)
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request clash /connections: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clash /connections returned HTTP %d", resp.StatusCode)
	}
	var out ConnectionsResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode clash /connections: %w", err)
	}
	return &out, nil
}

func (c *Client) GetProxySelection(ctx context.Context, selectorTag string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/proxies/"+selectorTag, nil)
	if err != nil {
		return "", fmt.Errorf("build clash GET /proxies/%s: %w", selectorTag, err)
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("request clash GET /proxies/%s: %w", selectorTag, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("clash GET /proxies/%s returned HTTP %d", selectorTag, resp.StatusCode)
	}
	var payload struct {
		Now string `json:"now"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", fmt.Errorf("decode clash GET /proxies/%s: %w", selectorTag, err)
	}
	return payload.Now, nil
}

func (c *Client) SetProxySelection(ctx context.Context, selectorTag, target string) error {
	body, _ := json.Marshal(map[string]string{"name": target})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+"/proxies/"+selectorTag, strings.NewReader(string(body)))
	if err != nil {
		return fmt.Errorf("build clash PUT /proxies/%s: %w", selectorTag, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request clash PUT /proxies/%s: %w", selectorTag, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("clash PUT /proxies/%s returned HTTP %d", selectorTag, resp.StatusCode)
	}
	return nil
}

func (c *Client) DeleteConnection(ctx context.Context, connID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.baseURL+"/connections/"+connID, nil)
	if err != nil {
		return fmt.Errorf("build clash DELETE /connections/%s: %w", connID, err)
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request clash DELETE /connections/%s: %w", connID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("clash DELETE /connections/%s returned HTTP %d", connID, resp.StatusCode)
	}
	return nil
}

type connCounters struct {
	upload   int64
	download int64
}

type PollSummary struct {
	ActiveByAttr map[identity.Attribution]int
	TotalActive  int
	NewConnCount int
	BytesByAttr  map[identity.Attribution]int64
}

type Collector struct {
	client   *Client
	resolver *identity.RelayResolver
	location *time.Location

	mu             sync.Mutex
	hasBaseline    bool
	prevGlobalUp   int64
	prevGlobalDown int64
	connBaselines  map[string]connCounters
	buckets        map[store.TrafficBucketKey]store.TrafficDelta

	unavailSince   time.Time
	alertedUnavail bool

	onRestart     func()
	onOutage      func(string)
	onPollSummary func(time.Time, PollSummary)
}

func NewCollector(
	client *Client,
	resolver *identity.RelayResolver,
	location *time.Location,
	onRestart func(),
	onOutage func(string),
) *Collector {
	if location == nil {
		location = time.UTC
	}
	return &Collector{
		client:        client,
		resolver:      resolver,
		location:      location,
		connBaselines: make(map[string]connCounters),
		buckets:       make(map[store.TrafficBucketKey]store.TrafficDelta),
		onRestart:     onRestart,
		onOutage:      onOutage,
	}
}

func (c *Collector) SetOnPollSummary(fn func(time.Time, PollSummary)) {
	c.mu.Lock()
	c.onPollSummary = fn
	c.mu.Unlock()
}

func (c *Collector) Poll(ctx context.Context, now time.Time) error {
	resp, err := c.client.FetchConnections(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		c.recordOutage(now)
		return err
	}

	restarted, summary, onSummary := c.applySnapshot(resp, now)
	if restarted && c.onRestart != nil {
		c.onRestart()
	}
	if onSummary != nil {
		onSummary(now, summary)
	}
	return nil
}

func (c *Collector) recordOutage(now time.Time) {
	var fire bool
	c.mu.Lock()
	if c.unavailSince.IsZero() {
		c.unavailSince = now
	} else if !c.alertedUnavail && now.Sub(c.unavailSince) >= OutageAlertThreshold {
		c.alertedUnavail = true
		fire = true
	}
	c.mu.Unlock()

	if fire && c.onOutage != nil {
		c.onOutage("Clash API 不可达，计量暂停")
	}
}

func (c *Collector) applySnapshot(resp *ConnectionsResponse, now time.Time) (restarted bool, summary PollSummary, onSummary func(time.Time, PollSummary)) {
	c.mu.Lock()
	defer c.mu.Unlock()

	onSummary = c.onPollSummary
	summary = PollSummary{
		ActiveByAttr: make(map[identity.Attribution]int),
		TotalActive:  len(resp.Connections),
		BytesByAttr:  make(map[identity.Attribution]int64),
	}

	c.unavailSince = time.Time{}
	c.alertedUnavail = false

	// First poll establishes baseline so pre-existing traffic from before
	// proxy-guard started is not attributed to the current hour.
	if !c.hasBaseline {
		c.hasBaseline = true
		c.prevGlobalUp = resp.UploadTotal
		c.prevGlobalDown = resp.DownloadTotal
		for _, conn := range resp.Connections {
			c.connBaselines[conn.ID] = connCounters{upload: conn.Upload, download: conn.Download}
			attr := c.attributeConnection(conn)
			summary.ActiveByAttr[attr]++
		}
		return false, summary, onSummary
	}

	// Global counter drop indicates sing-box restarted: clear per-connection
	// baselines and treat post-restart counts from 0 as fresh positive deltas.
	if resp.UploadTotal < c.prevGlobalUp || resp.DownloadTotal < c.prevGlobalDown {
		restarted = true
		c.connBaselines = make(map[string]connCounters)
		c.prevGlobalUp = 0
		c.prevGlobalDown = 0
	}

	hour := now.In(c.location).Format(hourBucketLayout)
	nextBaselines := make(map[string]connCounters, len(resp.Connections))
	var attributedUp, attributedDown int64

	for _, conn := range resp.Connections {
		attr := c.attributeConnection(conn)
		summary.ActiveByAttr[attr]++

		prev, existed := c.connBaselines[conn.ID]
		if !existed {
			summary.NewConnCount++
		}
		du := conn.Upload - prev.upload
		dd := conn.Download - prev.download
		if du < 0 {
			du = conn.Upload
		}
		if dd < 0 {
			dd = conn.Download
		}
		nextBaselines[conn.ID] = connCounters{upload: conn.Upload, download: conn.Download}
		if du == 0 && dd == 0 {
			continue
		}

		key := store.TrafficBucketKey{Hour: hour, Attribution: attr}
		c.addBucketLocked(key, du, dd)
		summary.BytesByAttr[attr] += du + dd
		attributedUp += du
		attributedDown += dd
	}
	c.connBaselines = nextBaselines

	globalDu := resp.UploadTotal - c.prevGlobalUp
	globalDd := resp.DownloadTotal - c.prevGlobalDown
	c.prevGlobalUp = resp.UploadTotal
	c.prevGlobalDown = resp.DownloadTotal

	unaccUp := max(0, globalDu-attributedUp)
	unaccDown := max(0, globalDd-attributedDown)
	if unaccUp > 0 || unaccDown > 0 {
		key := store.TrafficBucketKey{
			Hour: hour,
			Attribution: identity.Attribution{
				Source:     identity.Wildcard,
				InboundTag: identity.Wildcard,
				Protocol:   identity.Wildcard,
				User:       identity.UnaccountedUser,
			},
		}
		c.addBucketLocked(key, unaccUp, unaccDown)
	}

	return restarted, summary, onSummary
}

func (c *Collector) attributeConnection(conn Connection) identity.Attribution {
	proto, inboundTag := identity.SplitMetadataType(conn.Metadata.Type)
	return identity.Attribution{
		Source:     c.resolver.ResolveSource(conn.Metadata.SourceIP),
		InboundTag: inboundTag,
		Protocol:   proto,
		User:       identity.ExtractUserFromChains(conn.Chains),
	}
}

func (c *Collector) addBucketLocked(key store.TrafficBucketKey, up, down int64) {
	cur := c.buckets[key]
	cur.Up += up
	cur.Down += down
	c.buckets[key] = cur
}

func (c *Collector) SnapshotPendingBuckets() map[store.TrafficBucketKey]store.TrafficDelta {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.buckets) == 0 {
		return nil
	}
	out := make(map[store.TrafficBucketKey]store.TrafficDelta, len(c.buckets))
	for k, v := range c.buckets {
		out[k] = v
	}
	return out
}

func (c *Collector) QueryLiveConnections(ctx context.Context, filter LiveConnectionFilter) ([]LiveConnection, int, error) {
	if c == nil || c.client == nil {
		return nil, 0, fmt.Errorf("clash client not configured")
	}
	resp, err := c.client.FetchConnections(ctx)
	if err != nil {
		return nil, 0, err
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}

	userFilter := strings.TrimSpace(filter.User)
	srcFilter := strings.TrimSpace(filter.Source)
	domFilter := strings.ToLower(strings.TrimSpace(filter.Domain))

	matched := make([]LiveConnection, 0, len(resp.Connections))
	for _, conn := range resp.Connections {
		attr := c.attributeConnection(conn)
		if userFilter != "" && !strings.EqualFold(attr.User, userFilter) {
			continue
		}
		if srcFilter != "" && !strings.EqualFold(attr.Source, srcFilter) {
			continue
		}
		if domFilter != "" {
			hostLower := strings.ToLower(conn.Metadata.Host)
			ipLower := strings.ToLower(conn.Metadata.DestinationIP)
			if !strings.Contains(hostLower, domFilter) && !strings.Contains(ipLower, domFilter) {
				continue
			}
		}
		matched = append(matched, LiveConnection{
			ID:              conn.ID,
			Attribution:     attr,
			Host:            conn.Metadata.Host,
			DestinationIP:   conn.Metadata.DestinationIP,
			DestinationPort: conn.Metadata.DestinationPort,
			Network:         conn.Metadata.Network,
			Upload:          conn.Upload,
			Download:        conn.Download,
			Start:           conn.Start,
			Rule:            conn.Rule,
		})
	}

	sort.Slice(matched, func(i, j int) bool {
		ti := matched[i].Upload + matched[i].Download
		tj := matched[j].Upload + matched[j].Download
		if ti != tj {
			return ti > tj
		}
		return matched[i].ID < matched[j].ID
	})

	total := len(matched)
	if len(matched) > limit {
		matched = matched[:limit]
	}
	return matched, total, nil
}

func (c *Collector) DrainBuckets() map[store.TrafficBucketKey]store.TrafficDelta {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.buckets) == 0 {
		return nil
	}
	drained := c.buckets
	c.buckets = make(map[store.TrafficBucketKey]store.TrafficDelta)
	return drained
}

func (c *Collector) RestoreBuckets(buckets map[store.TrafficBucketKey]store.TrafficDelta) {
	if len(buckets) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, d := range buckets {
		c.addBucketLocked(k, d.Up, d.Down)
	}
}
