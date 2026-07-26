import type { ReactNode } from "react";

import { LanguageProvider } from "../i18n";
import { ProductErrorBoundary } from "../product/error-boundary";
import { ProductProviders } from "../product/providers";

export function AppProviders({ children }: { children: ReactNode }) {
  return (
    <ProductErrorBoundary>
      <LanguageProvider>
        <ProductProviders>{children}</ProductProviders>
      </LanguageProvider>
    </ProductErrorBoundary>
  );
}
