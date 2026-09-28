"""Custom HTTP app that secures this agent's A2A endpoints (see nemo.server.app).

The public agent card omits the skills' input schema; authenticated callers
get the full card via GetExtendedAgentCard.
"""

from nemo.a2a import strip_skill_metadata
from nemo.server.app import config_from_env, create_app

app = create_app(config_from_env(public_card_filter=strip_skill_metadata))
