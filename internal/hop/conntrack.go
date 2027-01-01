package hop

// Conntrack identifies a backend for reviewed planning only.
type Conntrack interface{ reviewedConntrack() }
