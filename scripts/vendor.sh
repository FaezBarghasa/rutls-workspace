#!/usr/bin/env bash
#
# Vendor Script for rutls-workspace
#
# This script packages rutls-core and boring-rustls-provider for vendoring
# in other projects, since they are not published to crates.io.
#
# Usage:
#   ./scripts/vendor.sh [output-dir]
#
# Default output directory is ./vendor

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Get script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Output directory
OUTPUT_DIR="${1:-${WORKSPACE_DIR}/vendor}"

echo -e "${GREEN}=== Rutls Vendor Script ===${NC}"
echo ""
echo "Workspace: ${WORKSPACE_DIR}"
echo "Output:    ${OUTPUT_DIR}"
echo ""

# Create output directory
mkdir -p "${OUTPUT_DIR}"

# Function to copy crate
copy_crate() {
    local crate_name=$1
    local source_dir="${WORKSPACE_DIR}/${crate_name}"
    local dest_dir="${OUTPUT_DIR}/${crate_name}"
    
    echo -e "${YELLOW}Copying ${crate_name}...${NC}"
    
    if [ ! -d "${source_dir}" ]; then
        echo -e "${RED}Error: ${source_dir} not found${NC}"
        exit 1
    fi
    
    # Remove existing destination
    rm -rf "${dest_dir}"
    
    # Copy source
    mkdir -p "${dest_dir}"
    
    # Copy essential files
    cp -r "${source_dir}/src" "${dest_dir}/"
    cp "${source_dir}/Cargo.toml" "${dest_dir}/"
    
    # Copy optional files if they exist
    [ -f "${source_dir}/README.md" ] && cp "${source_dir}/README.md" "${dest_dir}/" || true
    [ -f "${source_dir}/LICENSE" ] && cp "${source_dir}/LICENSE" "${dest_dir}/" || true
    [ -f "${source_dir}/LICENSE-APACHE" ] && cp "${source_dir}/LICENSE-APACHE" "${dest_dir}/" || true
    [ -f "${source_dir}/LICENSE-MIT" ] && cp "${source_dir}/LICENSE-MIT" "${dest_dir}/" || true
    [ -f "${source_dir}/build.rs" ] && cp "${source_dir}/build.rs" "${dest_dir}/" || true
    
    echo -e "${GREEN}✓ ${crate_name} copied${NC}"
}

# Copy crates
copy_crate "rutls-core"
copy_crate "boring-rustls-provider"

# Create README
cat > "${OUTPUT_DIR}/README.md" << 'EOF'
# Rutls Vendored Dependencies

This directory contains vendored copies of `rutls-core` and `boring-rustls-provider`
which are not published to crates.io.

## Usage

Add these to your `Cargo.toml`:

```toml
[dependencies]
rutls = "0.1"

[patch.crates-io]
rutls-core = { path = "vendor/rutls-core" }
boring-rustls-provider = { path = "vendor/boring-rustls-provider" }
```

## Alternative: Git Dependencies

If you prefer to use git dependencies instead of vendoring:

```toml
[dependencies]
rutls = { git = "https://github.com/yourusername/rutls-workspace", branch = "main" }
```

## System Requirements

For BoringSSL backend (optional):
- CMake
- C/C++ compiler
- libclang
- Go (for BoringSSL build)

By default, the ring backend is used which requires no additional dependencies.

## License

See individual crate LICENSE files.
EOF

# Create integration instructions
cat > "${OUTPUT_DIR}/INTEGRATION.md" << 'EOF'
# Integrating Rutls into Your Project

## Method 1: Vendored Dependencies (Recommended for Offline Builds)

1. Copy the `vendor/` directory to your project:
   ```bash
   cp -r vendor/ /path/to/your/project/
   ```

2. Update your `Cargo.toml`:
   ```toml
   [dependencies]
   rutls = "0.1"
   
   [patch.crates-io]
   rutls-core = { path = "vendor/rutls-core" }
   boring-rustls-provider = { path = "vendor/boring-rustls-provider" }
   ```

3. Build your project:
   ```bash
   cargo build
   ```

## Method 2: Git Dependencies

Add to your `Cargo.toml`:

```toml
[dependencies]
rutls = { git = "https://github.com/yourusername/rutls-workspace" }
```

## Method 3: Local Path (Development)

If you have the rutls-workspace cloned locally:

```toml
[dependencies]
rutls = { path = "/path/to/rutls-workspace/rutls" }
```

## Verification

After integration, verify it works:

```rust
use rutls::presets;
use rutls::connector::RutlsConnector;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    rutls::init()?;
    let connector = RutlsConnector::with_fingerprint(presets::chrome_120())?;
    println!("Rutls initialized successfully!");
    Ok(())
}
```

## Troubleshooting

### BoringSSL Build Fails

If you get BoringSSL build errors:

1. Install dependencies:
   ```bash
   # Ubuntu/Debian
   sudo apt-get install cmake golang-go nasm libclang-dev
   
   # macOS
   brew install cmake go nasm llvm
   ```

2. Or use the ring backend (default):
   ```toml
   [dependencies]
   boring-rustls-provider = { version = "0.1", default-features = false }
   ```

### Linker Errors

If you see "multiple definition" errors, ensure you're using the vendored
dependencies via `[patch.crates-io]` and not mixing versions.

### Feature Flags

Enable QUIC/HTTP3 support:

```toml
[dependencies]
rutls = { version = "0.1", features = ["quic"] }
```

## Support

For issues, please file a bug report at:
https://github.com/yourusername/rutls-workspace/issues
EOF

# Create version info
cat > "${OUTPUT_DIR}/VERSION" << EOF
Rutls Workspace Vendor Package
Generated: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Git Commit: $(cd "${WORKSPACE_DIR}" && git rev-parse HEAD 2>/dev/null || echo "unknown")
Git Branch: $(cd "${WORKSPACE_DIR}" && git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "unknown")
EOF

# Create checksums
echo -e "${YELLOW}Generating checksums...${NC}"
(cd "${OUTPUT_DIR}" && find . -type f -name "*.rs" -o -name "Cargo.toml" | sort | xargs sha256sum > CHECKSUMS.txt)

echo ""
echo -e "${GREEN}=== Vendoring Complete ===${NC}"
echo ""
echo "Output directory: ${OUTPUT_DIR}"
echo ""
echo "Contents:"
ls -lh "${OUTPUT_DIR}"
echo ""
echo -e "${YELLOW}Next steps:${NC}"
echo "1. Copy the vendor/ directory to your project"
echo "2. Add [patch.crates-io] section to your Cargo.toml"
echo "3. See ${OUTPUT_DIR}/INTEGRATION.md for detailed instructions"
echo ""
echo -e "${GREEN}Done!${NC}"
