package diag

// Service is service.json: how the agent is run on this host, where that
// can be found without privileges or new dependencies.
type Service struct {
	Manager   string            `json:"manager"`
	Collected bool              `json:"collected"`
	UnitFiles []string          `json:"unit_files,omitempty"`
	State     map[string]string `json:"state,omitempty"`
	Note      string            `json:"note,omitempty"`
}

// serviceName is the unit or task name the README's install steps use.
const serviceName = "verifyx-agentd"
