import { BrowserRouter, Route, Routes } from "./lib/router";
import { Layout } from "./components/Layout";
import { ErrorBoundary, NotFoundPage } from "./components/ui";
import { ConfigProvider, useConfig } from "./config";
import { CreatePage } from "./pages/CreatePage";
import { DashboardPage } from "./pages/DashboardPage";
import { HelpPage } from "./pages/HelpPage";
import { InboxPage } from "./pages/InboxPage";
import { OpenPage } from "./pages/OpenPage";
import { ReceiptPage } from "./pages/ReceiptPage";
import { ReceiptsPage } from "./pages/ReceiptsPage";
import { RequestCreatePage } from "./pages/RequestCreatePage";
import { RespondPage } from "./pages/RespondPage";

function HelpOrNotFound() {
  return useConfig().ui.helpPage ? <HelpPage /> : <NotFoundPage />;
}

/** The pages, below a router (BrowserRouter in the app, MemoryRouter in the build's prerender). */
export function AppRoutes() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<CreatePage />} />
        <Route path="s/:id" element={<OpenPage />} />
        <Route path="receipt" element={<ReceiptPage />} />
        <Route path="request" element={<RequestCreatePage />} />
        <Route path="r/:id" element={<RespondPage />} />
        <Route path="inbox/:id" element={<InboxPage />} />
        <Route path="dashboard" element={<DashboardPage />} />
        <Route path="receipts" element={<ReceiptsPage />} />
        <Route path="help" element={<HelpOrNotFound />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}

export function App() {
  return (
    <ErrorBoundary>
      <ConfigProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </ConfigProvider>
    </ErrorBoundary>
  );
}
