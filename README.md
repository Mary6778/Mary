# Sing-box
Sing-box "One-Click" 2-Protocol Version (Tuic, and Shadowsocks-2022 - Lite Edition)

Run the ‘all-in-one initialization command’ by pasting the code and pressing Enter.

	apt update -y && apt upgrade -y

Install basic tools
	
	apt install -y curl wget sudo socat cron unzip

Set time zone
	
    apt install systemd-timesyncd -y
 
    timedatectl set-timezone Asia/Shanghai

Run the BBR acceleration script

    sudo bash -c 'echo "net.core.default_qdisc=fq" >> /etc/sysctl.conf && echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf && sysctl -p'

Deploy a multi-protocol Sing-box instance with a one-click script
	
	bash <(curl -fsSL https://raw.githubusercontent.com/Mary6778/Mary/main/install-ss2022-tuic.sh)
	
规则设计参考了 fscarmen/client_template,thanks
