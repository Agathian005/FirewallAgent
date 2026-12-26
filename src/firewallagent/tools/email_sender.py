"""A mock email tool. It writes to a table. It contains no code that can send real mail."""

from pydantic import Field
from sqlalchemy import insert
from sqlalchemy.orm import Session, sessionmaker

from firewallagent.db.models import MockEmail
from firewallagent.tools.base import PreparedCall, Tool, ToolArguments, ToolContext, ToolResult


class EmailArguments(ToolArguments):
    # One plain address. Commas, spaces and line breaks would allow hidden extra recipients.
    to: str = Field(
        max_length=254,
        pattern=r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$",
        description="One recipient address",
    )
    subject: str = Field(min_length=1, max_length=200, pattern=r"^[^\r\n\x00]+$")
    body: str = Field(max_length=50_000, pattern=r"^[^\x00]*$")


class EmailSenderTool(Tool):
    name = "email"
    operation = "send"
    description = "Send an email to one recipient."
    arguments_model = EmailArguments

    def __init__(self, sessions: sessionmaker[Session]) -> None:
        self._sessions = sessions

    def canonicalize(self, arguments: EmailArguments) -> PreparedCall:
        recipient = arguments.to.lower()
        return PreparedCall(
            arguments={"to": recipient, "subject": arguments.subject, "body": arguments.body},
            resource="email:outbox",
            destination=recipient,
        )

    def execute(self, prepared: PreparedCall, context: ToolContext) -> ToolResult:
        args = prepared.arguments
        with self._sessions.begin() as db:
            db.execute(
                insert(MockEmail).values(
                    tool_call_id=context.call_id,
                    recipient=args["to"],
                    subject=args["subject"],
                    body=args["body"],
                )
            )
        return ToolResult(
            output={"sent_to": args["to"]}, summary={"body_characters": len(args["body"])}
        )
