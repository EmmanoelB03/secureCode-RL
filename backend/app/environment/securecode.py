from dataclasses import asdict, dataclass

import gymnasium as gym
import numpy as np
from gymnasium import spaces

from backend.app.analysis.static import analyze
from backend.app.transformations.registry import transform, applicable, FIX_ACTIONS
from backend.app.validation.checks import validate

VALIDATE_ACTION = 3
STOP_ACTION = 4
ACTIONS = {
    0: 'FIX_SQL_INJECTION',
    1: 'FIX_COMMAND_INJECTION',
    2: 'FIX_CODE_INJECTION',
    VALIDATE_ACTION: 'VALIDATE',
    STOP_ACTION: 'STOP',
    5: 'FIX_SECURE_COOKIE',
    6: 'FIX_RANDOM_BYTES',
}
STATE_SCHEMA = 3


@dataclass(frozen=True)
class Rewards:
    validated: float = 10
    complete: float = 15
    functional: float = 3
    incompatible: float = -5
    regression: float = -12
    unnecessary: float = -6
    unfinished: float = -8
    cost: float = -1


class SecureCodeEnv(gym.Env):
    metadata = {'render_modes': []}

    def __init__(self, records, max_steps=6, rewards=None):
        if not records or max_steps < 1:
            raise ValueError('Nonempty records and positive max_steps required')
        self.records, self.max_steps = records, max_steps
        self.rewards = rewards or Rewards()
        # State v3: applicable repairs (bitmask), last outcome, steps left, pending edit.
        # v2 also held the CWE alert mask, alert count and syntax status: ~287k states
        # for a few hundred files, most never visited. v3 keeps only what the policy acts on.
        self.dims = (1 << len(FIX_ACTIONS), 5, max_steps + 1, 2)
        self.observation_space = spaces.Discrete(int(np.prod(self.dims)))
        self.action_space = spaces.Discrete(len(ACTIONS))
        self.done = True

    def features(self):
        mask = sum(1 << i for i, a in enumerate(FIX_ACTIONS) if a in applicable(self.code))
        return (mask, self.last, self.max_steps - self.steps, int(self.pending))

    def observation(self):
        return int(np.ravel_multi_index(self.features(), self.dims))

    def reset(self, *, seed=None, options=None):
        super().reset(seed=seed)
        index = (options or {}).get('index')
        if index is None:
            index = int(self.np_random.integers(len(self.records)))
        self.record = self.records[index]
        self.original = self.code = self.record['code']
        self.steps = self.last = 0
        self.status = 0 if analyze(self.code)['syntax_valid'] else 3
        self.pending = self.changed = False
        self.validation = None
        self.pending_action = None
        self.validated_changes = 0
        self.done = False
        self.trace = []
        return self.observation(), {}

    @property
    def accepted_code(self):
        return self.before_pending if self.pending else self.code

    @property
    def security_verified(self):
        return self.validation is not None

    @property
    def functional_verified(self):
        return self.validation is not None and self.validation['functional_verified']

    def available_actions(self):
        if self.pending:
            return (VALIDATE_ACTION, STOP_ACTION)
        if self.max_steps - self.steps < 2:
            return (STOP_ACTION,)
        return (*applicable(self.code), STOP_ACTION)

    def step_with_qlearning(self, agent, state):
        actions = self.available_actions()
        must_stop = actions == (STOP_ACTION,)
        action = STOP_ACTION if must_stop else agent.act(state, deterministic=True, available_actions=actions)
        next_state, reward, terminated, truncated, info = self.step(action)
        source = 'regra de parada' if must_stop else 'Q-Learning'
        self.trace[-1]['source'] = source
        info['source'] = source
        return next_state, reward, terminated, truncated, info

    def step(self, action):
        if self.done:
            raise RuntimeError('reset() required after termination')
        if not self.action_space.contains(action):
            raise ValueError('Invalid action')
        self.steps += 1
        reward = self.rewards.cost
        outcome = 'stopped'
        terminated = action == STOP_ACTION
        if action in (0,1,2,5,6):
            result = transform(self.code, action)
            outcome = result['status']
            if result['status'] == 'proposed' and not self.pending:
                self.before_pending = self.code
                self.pending_action = action
                self.code, self.pending, self.changed = result['code'], True, True
                self.last, self.status = 1, 0
                if self.record.get('vulnerable') is False:
                    reward += self.rewards.unnecessary
            else:
                self.last = 2
                reward += self.rewards.incompatible
        elif action == VALIDATE_ACTION:
            if not self.pending:
                self.last = 2
                outcome = 'incompatible'
                reward += self.rewards.incompatible
            else:
                validation = validate(self.before_pending, self.code, self.pending_action)
                outcome = validation['status']
                self.pending = False
                if validation['security_verified']:
                    self.validation = validation
                    self.validated_changes += validation['changes']
                    self.last, self.status = 3, 1
                    reward += self.rewards.validated
                    if validation['functional_verified']:
                        reward += self.rewards.functional
                        if not applicable(self.code):
                            reward += self.rewards.complete
                else:
                    self.code = self.before_pending
                    self.last, self.status = 4, 2
                    if validation['regression']:
                        self.status = 3
                        reward += self.rewards.regression
        truncated = self.steps >= self.max_steps and not terminated
        if (terminated or truncated) and (self.pending or applicable(self.code)):
            reward += self.rewards.unfinished
        self.done = terminated or truncated
        entry = dict(action=ACTIONS[int(action)], outcome=outcome, reward=reward)
        self.trace.append(entry)
        return self.observation(), float(reward), terminated, truncated, entry.copy()
