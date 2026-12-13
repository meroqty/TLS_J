set -eu
cd "$(dirname "$0")"
bash certs.sh
g++ -std=c++17 -Wall -Wextra -O2 tcp.cpp -o tcp -lssl -lcrypto
python3 demo.py
