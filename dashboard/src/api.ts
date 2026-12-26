import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

const KEY = "firewallagent-key";

// sessionStorage: the key is gone when the tab closes, and other tabs do not see it.
export const savedKey = () => sessionStorage.getItem(KEY);
export const saveKey = (key: string) => sessionStorage.setItem(KEY, key);
export const forgetKey = () => sessionStorage.removeItem(KEY);

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** The server explains a refusal either as one sentence or as a list of field problems. */
export function explain(status: number, body: unknown): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((p: { loc?: unknown[]; msg?: string }) => {
        const field = p.loc?.filter((x) => x !== "body").join(" ");
        return field ? `${field}: ${p.msg}` : p.msg;
      })
      .join("; ");
  }
  return `The server answered with error ${status}.`;
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${savedKey() ?? ""}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "The FirewallAgent server cannot be reached. Is it running?");
  }
  if (response.status === 204) return undefined as T;
  const answer: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401) window.dispatchEvent(new Event("signed-out"));
    throw new ApiError(response.status, explain(response.status, answer));
  }
  return answer as T;
}

/** Read from the API and keep it fresh. `every` is in seconds. */
export function useApi<T>(path: string, every: number | false = 10) {
  return useQuery<T, ApiError>({
    queryKey: [path],
    queryFn: () => request<T>("GET", path),
    refetchInterval: every && every * 1000,
    placeholderData: keepPreviousData,
  });
}

/** Change something through the API, then refresh everything on screen. */
export function useChange<Input, Output = unknown>(
  send: (input: Input) => Promise<Output>,
  after?: (output: Output) => void,
) {
  const client = useQueryClient();
  return useMutation<Output, ApiError, Input>({
    mutationFn: send,
    onSuccess: (output) => {
      after?.(output);
      return client.invalidateQueries();
    },
  });
}
