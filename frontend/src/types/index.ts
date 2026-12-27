export type SignatureStatus =
  | "draft"
  | "sent"
  | "viewed"
  | "partially_signed"
  | "completed"
  | "declined"
  | "expired"
  | "canceled";

export type FieldType = "signature" | "initials" | "name" | "date" | "checkbox" | "text";

export type WorkflowMode = "sequential" | "parallel";

export interface UserProfile {
  id: string;
  org_id: string;
  email: string;
  full_name: string;
  role: "owner" | "admin" | "member" | "viewer";
  mfa_enabled: boolean;
  locale: string;
  permissions?: string[];
}

export interface SignatureField {
  field_id: string;
  field_type: FieldType;
  page: number;
  x: number;
  y: number;
  width: number;
  height: number;
  signer_role?: string | null;
  signer_id?: string | null;
  label?: string | null;
  required: boolean;
  confidence?: number | null;
  source?: string | null;
}

export interface SignerRecord {
  signer_id?: string;
  name: string;
  email: string;
  role: string;
  routing_order: number;
  require_otp?: boolean;
  message?: string;
  status?: "pending" | "invited" | "viewed" | "signed" | "declined";
  viewed_at?: string | null;
  signed_at?: string | null;
  declined_at?: string | null;
  decline_reason?: string | null;
}

export interface DocumentLibraryItem {
  document_id: string;
  title: string;
  filename: string;
  folder: string;
  tags: string[];
  current_version: number;
  sha256: string;
  page_count: number;
  file_size_bytes: number;
  malware_scan_status: string;
  created_at: string;
  updated_at: string;
  fields: SignatureField[];
  versions: Array<{
    version_number: number;
    sha256: string;
    page_count: number;
    change_note: string;
    created_at: string;
  }>;
}

export interface EmailDeliveryStatus {
  signer_id: string;
  email: string;
  delivery_id: string;
  status: string;
  error_message?: string | null;
  sent_at?: string | null;
}

export interface SignatureRequestRecord {
  request_id: string;
  document_id: string;
  document_version: number;
  template_id?: string | null;
  title: string;
  status: SignatureStatus;
  workflow_mode: WorkflowMode;
  fields: SignatureField[];
  expires_at?: string | null;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
  signed_document_sha256?: string | null;
  audit_certificate_sha256?: string | null;
  signers: SignerRecord[];
  signing_links?: Record<string, string>;
  email_deliveries?: EmailDeliveryStatus[];
  delivery_failures?: EmailDeliveryStatus[];
}

export interface TemplateItem {
  template_id: string;
  name: string;
  description: string;
  document_id: string;
  default_workflow_mode: WorkflowMode;
  roles: string[];
  fields: SignatureField[];
  default_expiration_days: number;
  created_at: string;
}

export interface SignatureValue {
  mode: "type" | "draw" | "upload";
  text?: string;
  image_data_url?: string;
}
