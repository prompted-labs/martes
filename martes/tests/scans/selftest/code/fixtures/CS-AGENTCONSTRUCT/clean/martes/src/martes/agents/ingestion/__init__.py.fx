def build_ingestion_agent(role, model):
    names = m3_output_tools(role)
    REGISTRY.verify_agent_tools(role, names)
    return Agent(model, output_type=str, tools=list(names))
