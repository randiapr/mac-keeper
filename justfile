set shell := ["bash", "-euo", "pipefail", "-c"]

# Show available recipes
default:
    @just --list

# Sync project dependencies (including surrealdb[embedded])
sync:
    uv sync

# Launch the Tkinter Activity Monitor GUI
run interval="2.0":
    uv run mac-keeper --interval "{{interval}}"

# Run the full unit test suite
test:
    uv run python -m unittest discover -s tests -v

# Capture a headless snapshot into the embedded SurrealKV database
snapshot label="" delay="1.0":
    uv run mac-keeper --snapshot --sample-delay "{{delay}}" --label "{{label}}"

# Capture and export a headless snapshot directly to JSON, CSV, or Markdown
snapshot-export output label="" delay="1.0":
    uv run mac-keeper --snapshot --sample-delay "{{delay}}" --label "{{label}}" --output "{{output}}"

# List snapshots stored in the embedded SurrealKV database
snapshots:
    uv run mac-keeper --list-snapshots

# Compare two snapshots stored in SurrealKV
compare baseline target:
    uv run mac-keeper --compare "{{baseline}}" "{{target}}"

# Print the current package version
version:
    @uv run python -c "import mac_keeper; print(f'v{mac_keeper.__version__}')"

# Build distribution artifacts (wheel + sdist)
build:
    uv build

# Build standalone binary for the current OS/arch using PyInstaller
build-bin:
    uv run --with "pyinstaller>=6.11" pyinstaller --noconfirm --clean --onefile --name mac-keeper --icon src/mac_keeper/assets/mac-keeper.icns --paths src --collect-all surrealdb --collect-all surrealdb_embedded --collect-submodules mac_keeper --collect-data mac_keeper --hidden-import tkinter --hidden-import tkinter.ttk --hidden-import tkinter.filedialog --hidden-import tkinter.messagebox src/mac_keeper/__main__.py

# Build macOS .app bundle with application icon using PyInstaller
build-app:
    uv run --with "pyinstaller>=6.11" pyinstaller --noconfirm --clean --onedir --windowed --name mac-keeper --icon src/mac_keeper/assets/mac-keeper.icns --osx-bundle-identifier com.mac-keeper.app --paths src --collect-all surrealdb --collect-all surrealdb_embedded --collect-submodules mac_keeper --collect-data mac_keeper --hidden-import tkinter --hidden-import tkinter.ttk --hidden-import tkinter.filedialog --hidden-import tkinter.messagebox src/mac_keeper/__main__.py

# Remove build artifacts and Python caches
clean:
    rm -rf build dist release *.spec src/*.egg-info
    find src tests -type d -name "__pycache__" -prune -exec rm -rf {} +
