"""RL Agents for Attack Strategy Learning"""

# DQN needs PyTorch; the bandit optimizer does not. Import DQN only when
# torch is installed, so `ml.agents.multi_armed_bandit` loads without it.
try:
    from .dqn import DQNAgent, DQNConfig
except ImportError:  # torch not installed
    __all__ = []
else:
    __all__ = ['DQNAgent', 'DQNConfig']
