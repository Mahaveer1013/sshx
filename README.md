# SSH Manager (ss)

A professional terminal-based SSH manager with a clean TUI interface, inspired by modern tools like Termius and RoyalTS.

## Features

- 🚀 **Fast & Keyboard-friendly** - Full keyboard navigation
- 📁 **Host Management** - Store unlimited SSH hosts with aliases
- 🔍 **Search & Filter** - Fuzzy search and tag-based filtering
- 🔒 **Secure** - Encrypted password storage
- 🎨 **Beautiful TUI** - Clean, modern interface with colored status indicators
- 📝 **Notes** - Add notes to each host
- 🏷️ **Tags** - Organize hosts with tags
- ⚡ **Quick Connect** - Connect directly via command line

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/ssh-manager.git
cd ssh-manager

# Build the release version
cargo build --release

# Install to your PATH
cp target/release/ss ~/.local/bin/  # or /usr/local/bin/