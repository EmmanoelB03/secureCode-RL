"""Q-Learning with linear function approximation (semi-gradient), Q(s, a) = w_a · x(s).

Same interface as the tabular agent, so the environments, ``fit`` and
``rollout`` treat both alike.  ``x(s)`` is built from the decoded state by a
caller-supplied ``features`` function; weights are shared across every state,
so a value learned on one count combination carries over to unseen ones.
"""
import numpy as np


class LinearQAgent:
    def __init__(self, states, actions=7, *, features, n_features, alpha=.01, gamma=.95, epsilon=1.,
                 epsilon_min=.05, epsilon_decay=.995, seed=42):
        self.features = features
        self.w = np.zeros((actions, n_features))
        self.alpha, self.gamma = alpha, gamma
        self.epsilon, self.epsilon_min, self.epsilon_decay = epsilon, epsilon_min, epsilon_decay
        self.rng = np.random.default_rng(seed)
        self.seed = seed
        self.visits = np.zeros(states, dtype=np.int64)

    def values(self, state, actions):
        return self.w[np.asarray(actions)] @ self.features(state)

    def act(self, state, deterministic=False, *, available_actions=None):
        actions = np.arange(self.w.shape[0]) if available_actions is None else np.asarray(available_actions)
        if not deterministic and self.rng.random() < self.epsilon:
            return int(self.rng.choice(actions))
        values = self.values(state, actions)
        tied = actions[np.isclose(values, values.max())]
        return int(tied[0] if deterministic else self.rng.choice(tied))

    def update(self, state, action, reward, next_state, done, *, next_actions=None):
        self.visits[state] += 1
        x = self.features(state)
        target = reward
        if not done:
            nxt = np.arange(self.w.shape[0]) if next_actions is None else next_actions
            target += self.gamma * self.values(next_state, nxt).max()
        self.w[action] += self.alpha * (target - self.w[action] @ x) * x

    def decay(self):
        self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)
