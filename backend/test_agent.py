
import asyncio
import os

from dotenv import load_dotenv
from openai import AsyncOpenAI

from agents import (
    Agent,
    Runner,
    OpenAIChatCompletionsModel,
    set_tracing_disabled,
)

load_dotenv("../.env")

client = AsyncOpenAI(
    api_key=os.getenv("GROQ_API_KEY"),
    base_url="https://api.groq.com/openai/v1",
)

set_tracing_disabled(True)

async def main():

    groq_model = OpenAIChatCompletionsModel(
        model="openai/gpt-oss-120b",
        openai_client=client,
    )

    agent = Agent(
        name="Test Agent",
        instructions="You are a helpful assistant.",
        model=groq_model,
    )

    result = await Runner.run(
        agent,
        "Say hello in one sentence.",
    )

    print(result.final_output)


if __name__ == "__main__":
    asyncio.run(main())

