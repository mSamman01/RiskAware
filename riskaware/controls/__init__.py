from .asset_inventory import AssetInventory
from .concurrent_logins import ConcurrentLogins
from .ddos import DDoSProtection
from .firewall import FirewallReview
from .hardening import Hardening
from .monitoring import ContinuousMonitoring
from .network_ports import NetworkPorts
from .password_policy import PasswordPolicy
from .patching import Patching
from .session_management import SessionManagement
from .user_behavior import UserBehavior

# Order = order in the report (by TCC control number)
ALL_CONTROLS = [
    AssetInventory(), ConcurrentLogins(), PasswordPolicy(), Patching(), Hardening(), SessionManagement(),
    NetworkPorts(), FirewallReview(), DDoSProtection(), UserBehavior(), ContinuousMonitoring(),
]
