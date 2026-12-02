package contract

import "encoding/json"

type Heartbeat struct {
	SchemaVersion  string         `json:"schema_version"`
	SentAt         string         `json:"sent_at"`
	Collector      Collector      `json:"collector"`
	LastSnapshotID LastSnapshotID `json:"last_snapshot_id,omitzero"`
}

// LastSnapshotID is omitted when Present is false and is null when Present is
// true and Value is nil. A non-nil Value holds the snapshot UUID.
type LastSnapshotID struct {
	Present bool
	Value   *string
}

func (id LastSnapshotID) IsZero() bool {
	return !id.Present
}

func (id LastSnapshotID) MarshalJSON() ([]byte, error) {
	return json.Marshal(id.Value)
}

func (id *LastSnapshotID) UnmarshalJSON(data []byte) error {
	var value *string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*id = LastSnapshotID{Present: true, Value: value}
	return nil
}

type Snapshot struct {
	SchemaVersion string       `json:"schema_version"`
	SnapshotID    string       `json:"snapshot_id"`
	CollectedAt   string       `json:"collected_at"`
	Trigger       string       `json:"trigger"`
	Collector     Collector    `json:"collector"`
	Host          Host         `json:"host"`
	Containers    []Container  `json:"containers"`
	Images        []Image      `json:"images"`
	Completeness  Completeness `json:"completeness"`
}

type Collector struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

type Host struct {
	Hostname      string    `json:"hostname"`
	OS            HostOS    `json:"os"`
	KernelRelease *string   `json:"kernel_release,omitempty"`
	Architecture  *string   `json:"architecture,omitempty"`
	Packages      []Package `json:"packages"`
}

type HostOS struct {
	ID         *string `json:"id,omitempty"`
	VersionID  *string `json:"version_id,omitempty"`
	PrettyName *string `json:"pretty_name,omitempty"`
}

type Package struct {
	Name         string  `json:"name"`
	Version      string  `json:"version"`
	Type         string  `json:"type"`
	Architecture *string `json:"architecture,omitempty"`
	PURL         *string `json:"purl,omitempty"`
}

type Container struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	ImageRef  string            `json:"image_ref"`
	ImageID   string            `json:"image_id"`
	StartedAt string            `json:"started_at"`
	Labels    map[string]string `json:"labels"`
	Ports     []Port            `json:"ports"`
	Networks  []string          `json:"networks"`
}

// Port uses json.Number to preserve integral values written with a decimal point or exponent.
type Port struct {
	ContainerPort json.Number  `json:"container_port"`
	Protocol      string       `json:"protocol"`
	HostIP        *string      `json:"host_ip,omitempty"`
	HostPort      *json.Number `json:"host_port,omitempty"`
}

type Image struct {
	ID          string    `json:"id"`
	RepoTags    []string  `json:"repo_tags"`
	RepoDigests []string  `json:"repo_digests"`
	SBOM        SBOM      `json:"sbom"`
	Packages    []Package `json:"packages"`
}

type SBOM struct {
	Status string  `json:"status"`
	Tool   *string `json:"tool,omitempty"`
}

type Completeness struct {
	Status string  `json:"status"`
	Issues []Issue `json:"issues"`
}

type Issue struct {
	Scope   string  `json:"scope"`
	Subject *string `json:"subject,omitempty"`
	Reason  string  `json:"reason"`
	Detail  *string `json:"detail,omitempty"`
}
