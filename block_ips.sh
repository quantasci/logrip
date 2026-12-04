#!/bin/bash

BLOCKLIST_FILE="blocklist.txt"
NFT_TABLE="logrip_filter"
NFT_CHAIN="logrip_chain"
NFT_SET="logrip_ips"

# Step 1: Clean old table/chain (optional safety)
HANDLE=$(sudo nft -a list ruleset | grep "@${LOGRIP=}" | sed -n 's/.*# handle \([0-9]*\)$/\1/p')
#--1a Delete matching rule
echo "Deleting old rules."
sudo nft delete rule inet $NFT_TABLE $NFT_CHAIN handle $HANDLE >/dev/null 2>&1
sudo nft delete chain inet $NFT_TABLE $NFT_CHAIN >/dev/null 2>&1
#--1b Delete the set
sudo nft delete set inet $NFT_TABLE $NFT_SET >/dev/null 2>&1
sudo nft delete table inet $NFT_TABLE >/dev/null 2>&1

# Step 2: Create table and chain
sudo nft add table inet $NFT_TABLE 
sudo nft add chain inet $NFT_TABLE $NFT_CHAIN '{ type filter hook prerouting priority 0; policy accept; }'

# Step 3: Create the IP set
sudo nft add set inet $NFT_TABLE $NFT_SET '{ type ipv4_addr; flags interval; }'

# Step 4: Filter and format the IPs
IP_LIST=$(grep -vE '^\s*#|^\s*$' "$BLOCKLIST_FILE" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | paste -sd, -)

echo "Entries: { $IP_LIST }"

# Step 5: Insert IPs into the nft set (quoted properly)
sudo nft add element inet $NFT_TABLE $NFT_SET "{ $IP_LIST }"

# Step 6: Add drop rule if not already present
if ! sudo nft list chain inet $NFT_TABLE $NFT_CHAIN | grep -q "@$NFT_SET"; then
    sudo nft insert rule inet $NFT_TABLE $NFT_CHAIN ip saddr @$NFT_SET log flags ip options prefix \"LOGRIP=\" drop
fi

echo "-------------"
echo "ACTIVE RULES:"
echo "-------------"
sudo nft list table inet $NFT_TABLE

echo "------------"
echo "RESTARTING NFTABLES:"
echo "------------"
sudo systemctl restart nftables
sudo systemctl status nftables

echo "------------"
echo "LOGRIP:"
echo "------------"
echo "IP blocklist applied. Look for errors above."
echo "  Confirm using:  > sudo nft list ruleset"
echo "  Clear old logs: > sudo truncate -s 0 /var/log/syslog"
echo "  Examine logs:   > sudo grep LOGRIP /var/log/syslog"
echo "  Real-time monitor: > sudo tail -f /var/log/syslog"
echo ""

