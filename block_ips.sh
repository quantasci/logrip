#!/bin/bash

BLOCKLIST_FILE="blocklist.txt"
NFT_TABLE="logrip_filter"
NFT_CHAIN="logrip_chain"
NFT_SET="logrip_ips"

# Step 1: Delete old table
echo "Deleting old rules."
sudo nft delete table inet "$NFT_TABLE" 2>/dev/null || true

# Step 2: Create table and chain
echo "Creating LOGRIP table and chain."
sudo nft add table inet "$NFT_TABLE"
sudo nft add chain inet "$NFT_TABLE" "$NFT_CHAIN" '{ type filter hook prerouting priority 0; policy accept; }'

# Step 3: Create the IP set
echo "Creating IP set."
sudo nft add set inet "$NFT_TABLE" "$NFT_SET" '{ type ipv4_addr; flags interval; }'

# Step 4: Filter and format the IPs
IP_LIST=$(grep -vE '^\s*#|^\s*$' "$BLOCKLIST_FILE" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | paste -sd, -)

echo "Entries: { $IP_LIST }"

# Step 5: Insert IPs into the nft set (quoted properly)
sudo nft add element inet "$NFT_TABLE" "$NFT_SET" "{ $IP_LIST }"

# Step 6: Add drop rule if not already present
sudo nft insert rule inet "$NFT_TABLE" "$NFT_CHAIN" ip saddr @"$NFT_SET" log prefix \"LOGRIP=\" flags ip options drop

# Step 7: Write the new fitler table to permanent file
echo "-------------"
echo "Output /etc/logrip.conf"
echo "-------------"
sudo nft list table inet "$NFT_TABLE" | sudo tee /etc/logrip.conf >/dev/null
sudo nft -c -f /etc/logrip.conf

# Step 8: Ensure the main nftables config loads it
NFT_CONFIG="/etc/nftables.conf"
INCLUDE_LINE='include "/etc/logrip.conf"'
echo "Checking $NFT_CONFIG"
if ! sudo grep -Fqx "$INCLUDE_LINE" "$NFT_CONFIG"; then
    echo "Logrip include: Adding /etc/logrip.conf include"
    echo "$INCLUDE_LINE" | sudo tee -a "$NFT_CONFIG" >/dev/null
else
    echo "Logrip include: Already exists."
fi

echo "------------"
echo "RESTARTING NFTABLES:"
echo "------------"
sudo nft -f /etc/nftables.conf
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

