package reader

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"gopkg.in/yaml.v3"
)

func readLocalConfig(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !withinRoot(filepath.Dir(path), path) {
		return nil, fmt.Errorf("not a regular in-project config: %s", path)
	}
	return os.ReadFile(path)
}

func hasRegularConfig(root string, names ...string) bool {
	for _, name := range names {
		path := filepath.Join(root, name)
		if isRegularFile(path) && withinRoot(root, path) {
			return true
		}
	}
	return false
}

func loadYAMLRemappings(root string, logf func(string, ...any)) []Remapping {
	var remappings []Remapping
	for _, name := range []string{"brownie-config.yaml", "brownie-config.yml", "ape-config.yaml", "ape-config.yml"} {
		content, err := readLocalConfig(filepath.Join(root, name))
		if err != nil {
			if !os.IsNotExist(err) {
				logf("  Could not read %s: %v", name, err)
			}
			continue
		}
		var cfg struct {
			Compiler struct {
				Solc struct {
					Remappings []string `yaml:"remappings"`
				} `yaml:"solc"`
			} `yaml:"compiler"`
			Solidity struct {
				Remappings []string `yaml:"import_remapping"`
			} `yaml:"solidity"`
		}
		if err := yaml.Unmarshal(content, &cfg); err != nil {
			logf("  Could not parse %s: %v", name, err)
			continue
		}
		remappings = append(remappings, remappingsFromSpecs(cfg.Compiler.Solc.Remappings)...)
		remappings = append(remappings, remappingsFromSpecs(cfg.Solidity.Remappings)...)
	}
	return remappings
}

type solidityCompilerSettings struct {
	Language string `json:"language"`
	Settings struct {
		Remappings []string `json:"remappings"`
	} `json:"settings"`
}

func compilerRemappingSpecs(data []byte) ([]string, error) {
	var config struct {
		solidityCompilerSettings
		Input *solidityCompilerSettings `json:"input"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, err
	}
	settings := config.solidityCompilerSettings
	if config.Input != nil {
		settings = *config.Input
	}
	if settings.Language != "Solidity" {
		return nil, nil
	}
	return settings.Settings.Remappings, nil
}

// Use compiler-derived mappings only when the local snapshots agree. A build
// for a different dependency version can otherwise bind the same import to
// unrelated code. Source contents and remote URLs in these files are not read
// as inputs; only remapping settings for locally available files are used.
func loadCompilerRemappings(root string, logf func(string, ...any)) []Remapping {
	var agreed []string
	for _, name := range compilerConfigFiles {
		content, err := readLocalConfig(filepath.Join(root, name))
		if err != nil {
			if !os.IsNotExist(err) {
				logf("  Could not read %s: %v", name, err)
			}
			continue
		}
		specs, err := compilerRemappingSpecs(content)
		if err != nil {
			logf("  Could not parse %s: %v", name, err)
			continue
		}
		if specs == nil {
			continue
		}
		if agreed != nil && !slices.Equal(agreed, specs) {
			logf("  Ignoring conflicting compiler remappings in %s", root)
			return nil
		}
		agreed = specs
	}
	return remappingsFromSpecs(agreed)
}
