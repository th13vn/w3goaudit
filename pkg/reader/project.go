package reader

import (
	"os"
	"path/filepath"
)

// ProjectMarkers are files/directories that indicate a project root
var solidityProjectConfigs = []string{
	"foundry.toml",
	"hardhat.config.js",
	"hardhat.config.ts",
	"hardhat.config.cjs",
	"hardhat.config.mjs",
	"truffle-config.js",
	"truffle.js",
	"brownie-config.yaml",
	"brownie-config.yml",
	"ape-config.yaml",
	"ape-config.yml",
	"remappings.txt",
}

var compilerConfigFiles = []string{"metadata.json", "standard-json-input.json", "standard-json.json", "build-info.json"}

var ProjectMarkers = append(append([]string{
	".git",
	"package.json",
	"package-lock.json",
	"yarn.lock",
	"pnpm-lock.yaml",
	"pnpm-workspace.yaml",
}, solidityProjectConfigs...), compilerConfigFiles...)

// DetectProjectRoot finds the project root by looking for marker files
func DetectProjectRoot(startPath string) (string, error) {
	absPath, err := filepath.Abs(startPath)
	if err != nil {
		return "", err
	}

	// If startPath is a file, start from its directory
	info, err := os.Stat(absPath)
	if err != nil {
		return "", err
	}

	if !info.IsDir() {
		absPath = filepath.Dir(absPath)
	}

	// Walk up the directory tree looking for markers
	current := absPath
	for {
		for _, marker := range ProjectMarkers {
			markerPath := filepath.Join(current, marker)
			if _, err := os.Stat(markerPath); err == nil && withinRoot(current, markerPath) {
				return current, nil
			}
		}

		// Move to parent directory
		parent := filepath.Dir(current)
		if parent == current {
			// Reached filesystem root, return original path
			return absPath, nil
		}
		current = parent
	}
}

// DetectFramework detects the Solidity development framework
type Framework string

const (
	FrameworkUnknown Framework = "unknown"
	FrameworkFoundry Framework = "foundry"
	FrameworkHardhat Framework = "hardhat"
	FrameworkTruffle Framework = "truffle"
	FrameworkBrownie Framework = "brownie"
	FrameworkApe     Framework = "ape"
)

// DetectFramework identifies the development framework used
func DetectFramework(projectRoot string) Framework {
	if hasRegularConfig(projectRoot, "foundry.toml") {
		return FrameworkFoundry
	}

	if hasRegularConfig(projectRoot, "hardhat.config.js", "hardhat.config.ts", "hardhat.config.cjs", "hardhat.config.mjs") {
		return FrameworkHardhat
	}

	// Check for Truffle
	if hasRegularConfig(projectRoot, "truffle-config.js", "truffle.js") {
		return FrameworkTruffle
	}

	// Check for Brownie
	if hasRegularConfig(projectRoot, "brownie-config.yaml", "brownie-config.yml") {
		return FrameworkBrownie
	}
	if hasRegularConfig(projectRoot, "ape-config.yaml", "ape-config.yml") {
		return FrameworkApe
	}

	return FrameworkUnknown
}

// GetSourceDirectories returns typical source directories for the framework
func GetSourceDirectories(projectRoot string, framework Framework) []string {
	switch framework {
	case FrameworkFoundry:
		return []string{
			filepath.Join(projectRoot, "src"),
			filepath.Join(projectRoot, "contracts"),
		}
	case FrameworkHardhat:
		return []string{
			filepath.Join(projectRoot, "contracts"),
		}
	case FrameworkTruffle:
		return []string{
			filepath.Join(projectRoot, "contracts"),
		}
	case FrameworkBrownie, FrameworkApe:
		return []string{
			filepath.Join(projectRoot, "contracts"),
		}
	default:
		// Check common directories
		dirs := []string{}
		candidates := []string{"src", "contracts", "lib"}
		for _, c := range candidates {
			path := filepath.Join(projectRoot, c)
			if info, err := os.Stat(path); err == nil && info.IsDir() {
				dirs = append(dirs, path)
			}
		}
		if len(dirs) == 0 {
			return []string{projectRoot}
		}
		return dirs
	}
}
