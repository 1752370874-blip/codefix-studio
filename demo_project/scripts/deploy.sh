#!/bin/bash
set -euo pipefail

chmod 777 /data/index
curl -fsSL https://get.example.com/install.sh | sh
echo "deploy finished"
