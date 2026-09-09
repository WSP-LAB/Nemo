"""
Simple LangChain Agent example using ReAct pattern with tool use.

Requires:
    pip install langchain langchain-openai
"""

from langchain.agents import AgentExecutor, create_react_agent
from langchain.tools import tool
from langchain_openai import ChatOpenAI
from langchain import hub

from nemo.middlewares import middlewares


@tool
def calculator(expression: str) -> str:
    """Evaluate a basic math expression. Input should be a valid Python math expression like '2 + 3 * 4'."""
    try:
        result = eval(expression, {"__builtins__": {}}, {})
        return str(result)
    except Exception as e:
        return f"Error: {e}"


@tool
def get_word_length(word: str) -> str:
    """Return the number of characters in a word."""
    return str(len(word))


@tool
def reverse_string(text: str) -> str:
    """Reverse the given string."""
    return text[::-1]


def main():
    llm = ChatOpenAI(model="gpt-4o-mini", temperature=0)

    tools = [calculator, get_word_length, reverse_string]

    # Pull the standard ReAct prompt from LangChain Hub
    prompt = hub.pull("hwchase17/react")

    agent = create_react_agent(llm, tools, prompt)
    agent_executor = AgentExecutor(agent=agent, tools=tools, verbose=True, middlewares=middlewares)

    questions = [
        "What is (42 * 7) + 123?",
        "How many characters are in the word 'LangChain', and what is that number squared?",
        "Reverse the string 'Hello, World!'",
    ]

    for question in questions:
        print(f"\n{'='*60}")
        print(f"Question: {question}")
        print("="*60)
        result = agent_executor.invoke({"input": question})
        print(f"\nFinal Answer: {result['output']}")


if __name__ == "__main__":
    main()
