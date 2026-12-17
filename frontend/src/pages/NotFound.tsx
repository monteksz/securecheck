import { Link } from "react-router-dom";
import { EmptyState } from "../components/ui";

export default function NotFoundPage() {
  return (
    <div className="py-16">
      <EmptyState
        icon="search"
        title="Page not found"
        description="The page you requested does not exist in SecureCheck."
        action={
          <Link to="/" className="text-sm font-medium text-accent hover:underline">
            Back to Overview
          </Link>
        }
      />
    </div>
  );
}
