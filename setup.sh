#!/bin/bash
sudo apt update
sudo apt install -y python3-pip python3-venv python3-dev build-essential sleuthkit libtsk-dev scalpel dosfstools ntfs-3g
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
echo "RecoShield environment ready hai!"
