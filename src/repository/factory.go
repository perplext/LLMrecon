package repository

import (
	"fmt"
)

// RepositoryCreator is a function that creates a repository instance
type RepositoryCreator func(config *Config) (Repository, error)

// Factory creates repository instances based on configuration
type Factory struct {
	// registeredTypes maps repository types to their creator functions
	registeredTypes map[RepositoryType]RepositoryCreator
}

// NewFactory creates a new repository factory
func NewFactory() *Factory {
	return &Factory{
		registeredTypes: make(map[RepositoryType]RepositoryCreator),
	}
}

// Register registers a repository creator for a specific type
func (f *Factory) Register(repoType RepositoryType, creator RepositoryCreator) {
	f.registeredTypes[repoType] = creator
}

// Create creates a repository instance based on the configuration
func (f *Factory) Create(config *Config) (Repository, error) {
	creator, exists := f.registeredTypes[config.Type]
	if !exists {
		return nil, fmt.Errorf("unsupported repository type: %s", config.Type)
	}

	return creator(config)
}

// DefaultFactory is the default repository factory with standard repository types registered
var DefaultFactory = NewFactory()

// init registers the standard repository types with the default factory
func init() {
	// Register all repository types
	DefaultFactory.Register(GitHub, NewGitHubRepository)
	DefaultFactory.Register(LocalFS, NewLocalFSRepository)
	DefaultFactory.Register(HTTP, NewHTTPRepository)

	// GitLab, database and S3 sources were archived in v0.16.0.
	for _, t := range []RepositoryType{GitLab, Database, S3} {
		DefaultFactory.Register(t, removedRepository(t))
	}
}

// removedRepository returns a creator for a repository type that was
// archived, so a config that still names it fails with a clear error.
func removedRepository(t RepositoryType) RepositoryCreator {
	return func(*Config) (Repository, error) {
		return nil, fmt.Errorf("%s repositories were removed in v0.16.0; see attic/v0-16-0-unreached", t)
	}
}

// Create creates a repository instance using the default factory
func Create(config *Config) (Repository, error) {
	return DefaultFactory.Create(config)
}
