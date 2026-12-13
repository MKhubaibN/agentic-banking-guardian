import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { AdminConsole } from "./components/admin/AdminConsole";
import "./styles.css";

// #admin... opens the bank's administration console; everything else is the customer's app.
const isAdmin = () => window.location.hash.startsWith("#admin");

function Root() {
  const [adminView, setAdminView] = useState(isAdmin);
  useEffect(() => {
    const on = () => setAdminView(isAdmin());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return adminView ? <AdminConsole /> : <App />;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
