import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ConfigProvider, App as AntdApp, theme } from "antd";
import { XProvider } from "@ant-design/x";
import xEnUS from "@ant-design/x/es/locale/en_US";
import xZhCN from "@ant-design/x/es/locale/zh_CN";
import enUS from "antd/locale/en_US";
import zhCN from "antd/locale/zh_CN";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { BrowserRouter } from "react-router-dom";

import { API_BASE_CHANGED_EVENT } from "../api";
import { useI18n } from "../i18n";

export function ProductProviders({ children }: { children: ReactNode }) {
  const { locale } = useI18n();
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 10_000,
            refetchOnWindowFocus: false,
            // The API client owns bounded retries for idempotent reads.
            // Retrying again here multiplied one tunnel outage into six
            // identical requests and kept the page waiting on stale failures.
            retry: 0,
          },
          mutations: {
            retry: 0,
          },
        },
      }),
  );

  useEffect(() => {
    const invalidateOnApiBaseChange = () => {
      void queryClient.invalidateQueries();
    };
    window.addEventListener(API_BASE_CHANGED_EVENT, invalidateOnApiBaseChange);
    return () => window.removeEventListener(API_BASE_CHANGED_EVENT, invalidateOnApiBaseChange);
  }, [queryClient]);

  const antdLocale = locale === "zh-CN" ? zhCN : enUS;
  const antXLocale = locale === "zh-CN" ? xZhCN : xEnUS;
  const antdTheme = useMemo(
    () => ({
      algorithm: theme.defaultAlgorithm,
      token: {
        colorPrimary: "#2563eb",
        colorSuccess: "#15803d",
        colorWarning: "#b45309",
        colorError: "#b42318",
        borderRadius: 12,
        fontFamily:
          'Inter, "Geist", "HarmonyOS Sans", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", "Noto Sans SC", "PingFang SC", "Microsoft YaHei", sans-serif',
      },
    }),
    [],
  );

  const routerBaseName = (import.meta.env.BASE_URL || "/").replace(/\/+$/, "");

  return (
    <ConfigProvider locale={antdLocale} theme={antdTheme} button={{ autoInsertSpace: false }}>
      <XProvider locale={antXLocale} theme={antdTheme}>
        <AntdApp>
          <QueryClientProvider client={queryClient}>
            <BrowserRouter basename={routerBaseName || undefined}>{children}</BrowserRouter>
          </QueryClientProvider>
        </AntdApp>
      </XProvider>
    </ConfigProvider>
  );
}
