import { Component, type ErrorInfo, type ReactNode } from "react";

type Props = { children: ReactNode; resetKey: string; title: string; retry: string };
type State = { failed: boolean };

/** Catches render crashes so one broken page does not blank the whole app. */
export default class ErrorBoundary extends Component<Props, State> {
  state: State = { failed: false };

  static getDerivedStateFromError(): State {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(error, info.componentStack);
  }

  componentDidUpdate(prev: Props) {
    // Moving to another screen clears the error.
    if (this.state.failed && prev.resetKey !== this.props.resetKey) this.setState({ failed: false });
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert" className="rounded border border-red-300 bg-red-50 p-3 text-sm text-red-800">
        <p className="mb-2">{this.props.title}</p>
        <button className="btn-secondary" onClick={() => this.setState({ failed: false })}>{this.props.retry}</button>
      </div>
    );
  }
}
