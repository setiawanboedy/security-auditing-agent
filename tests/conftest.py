import sys
from pathlib import Path

# Add agent-core directory to sys.path so `src` is directly importable
agent_core_dir = Path(__file__).resolve().parent.parent / "agent-core"
if str(agent_core_dir) not in sys.path:
    sys.path.insert(0, str(agent_core_dir))

