import { useMutation, useQueryClient } from "@tanstack/react-query";

import { ApiError } from "../api/client";
import { toast } from "../lib/store";

/** A mutation that refreshes the service screens and shows the error in French. */
export function useMutate<TArgs, TResult = unknown>(
  fn: (args: TArgs) => Promise<TResult>,
  options: {
    success?: string | ((result: TResult, args: TArgs) => string);
    invalidate?: string[][];
  } = {},
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: (result, args) => {
      for (const key of options.invalidate ?? [["today"], ["forecast"], ["signals"]]) {
        void queryClient.invalidateQueries({ queryKey: key });
      }
      const message =
        typeof options.success === "function" ? options.success(result, args) : options.success;
      if (message) toast(message);
    },
    onError: (error) =>
      toast(error instanceof ApiError ? error.message : "Action impossible.", true),
  });
}
