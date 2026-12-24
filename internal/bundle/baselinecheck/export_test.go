package baselinecheck

// PurgeVerifiedDocuments empties the cache of verified closure documents,
// so a benchmark or test can measure or check a verification without it.
func PurgeVerifiedDocuments() { verifiedDocuments.Purge() }
