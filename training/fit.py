from backend.app.agents.qlearning import QLearningAgent
from backend.app.environment.securecode import SecureCodeEnv, Rewards


def fit(records, config, seed, *, env_type=SecureCodeEnv, agent_factory=None):
    if config['episodes'] < 1:
        raise ValueError('episodes must be positive')
    env = env_type(records, config['max_steps'], Rewards(**config['rewards']))
    params = {k: config[k] for k in ('alpha', 'gamma', 'epsilon', 'epsilon_min', 'epsilon_decay')}
    factory = agent_factory or QLearningAgent
    agent = factory(env.observation_space.n, seed=seed, **params)
    history=[]
    for episode in range(config['episodes']):
        state,_ = env.reset(seed=seed if episode==0 else None)
        actions = env.available_actions()
        total=0
        while not env.done:
            action=agent.act(state, available_actions=actions)
            nxt,reward,terminated,truncated,_=env.step(action)
            done = terminated or truncated
            next_actions = None if done else env.available_actions()
            agent.update(state,action,reward,nxt,done,next_actions=next_actions)
            state, actions = nxt, next_actions
            total+=reward
        history.append(dict(episode=episode+1,reward=total,epsilon=agent.epsilon,
                            validated=int(env.security_verified),steps=env.steps))
        agent.decay()
    return agent,history,env
