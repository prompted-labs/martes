def build_ingestion_agent(role, model):
    agent = Agent(model, output_type=str)
    REGISTRY.verify_agent_tools(role, ())
    return agent
