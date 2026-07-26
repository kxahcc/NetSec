import { Alert, Button, Result } from "antd";
import { Component, type ErrorInfo, type ReactNode } from "react";

type ProductErrorBoundaryState = {
  error: Error | null;
  componentStack: string;
};

export class ProductErrorBoundary extends Component<{ children: ReactNode }, ProductErrorBoundaryState> {
  state: ProductErrorBoundaryState = { error: null, componentStack: "" };

  static getDerivedStateFromError(error: Error): ProductErrorBoundaryState {
    return { error, componentStack: "" };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    this.setState({ componentStack: info.componentStack || "" });
    console.error("NetSec Web product boundary", error, info.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <main className="product-fatal-boundary">
        <Result
          status="error"
          title="界面暂时无法继续 / The interface could not continue"
          subTitle="已保留本地任务数据。请刷新页面；若问题持续，请复制下方诊断信息。"
          extra={
            <Button type="primary" onClick={() => window.location.reload()}>
              刷新页面 / Reload
            </Button>
          }
        >
          <Alert
            type="error"
            showIcon
            message={this.state.error.message}
            description={
              <pre className="product-fatal-diagnostics">
                {this.state.componentStack || this.state.error.stack || "No component stack available."}
              </pre>
            }
          />
        </Result>
      </main>
    );
  }
}
