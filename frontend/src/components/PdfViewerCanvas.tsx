import React, { useEffect, useRef, useState } from "react";
import * as pdfjsLib from "pdfjs-dist";
import pdfWorkerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import { ChevronLeft, ChevronRight, Trash2, ZoomIn, ZoomOut } from "lucide-react";
import type { FieldType, SignatureField, SignatureValue } from "../types";

pdfjsLib.GlobalWorkerOptions.workerSrc = `${pdfWorkerUrl}${pdfWorkerUrl.includes("?") ? "&" : "?"}v=js2`;

interface PdfViewerCanvasProps {
  pdfBlob: Blob | null;
  fields: SignatureField[];
  mode: "edit" | "sign";
  selectedFieldId?: string | null;
  onSelectField?: (fieldId: string | null) => void;
  onUpdateField?: (field: SignatureField) => void;
  onDeleteField?: (fieldId: string) => void;
  onDropNewField?: (fieldType: FieldType, page: number, x: number, y: number) => void;
  fieldValues?: Record<string, unknown>;
  onClickSignField?: (field: SignatureField) => void;
  onChangeFieldValue?: (fieldId: string, value: unknown) => void;
}

const FIELD_COLORS: Record<FieldType, string> = {
  signature: "border-brand-600 bg-blue-50/85 text-brand-800",
  initials: "border-indigo-600 bg-indigo-50/85 text-indigo-800",
  name: "border-emerald-600 bg-emerald-50/85 text-emerald-800",
  date: "border-amber-600 bg-amber-50/85 text-amber-900",
  checkbox: "border-purple-600 bg-purple-50/85 text-purple-900",
  text: "border-slate-600 bg-slate-100/85 text-slate-900",
};

export function PdfViewerCanvas({
  pdfBlob,
  fields,
  mode,
  selectedFieldId,
  onSelectField,
  onUpdateField,
  onDeleteField,
  onDropNewField,
  fieldValues = {},
  onClickSignField,
  onChangeFieldValue,
}: PdfViewerCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [pageNum, setPageNum] = useState(1);
  const [numPages, setNumPages] = useState(1);
  const [scale, setScale] = useState(1.15);
  const [pageSize, setPageSize] = useState<{ width: number; height: number }>({ width: 612, height: 792 });
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const dragOffset = useRef<{ dx: number; dy: number }>({ dx: 0, dy: 0 });

  useEffect(() => {
    if (!pdfBlob) return;
    let cancelled = false;
    pdfBlob.arrayBuffer().then(async (buf) => {
      const loadingTask = pdfjsLib.getDocument({ data: new Uint8Array(buf) });
      const doc = await loadingTask.promise;
      if (!cancelled) {
        setPdfDoc(doc);
        setNumPages(doc.numPages);
        setPageNum(1);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [pdfBlob]);

  useEffect(() => {
    if (!pdfDoc || !canvasRef.current) return;
    let cancelled = false;
    pdfDoc.getPage(pageNum).then(async (page) => {
      if (cancelled || !canvasRef.current) return;
      const viewport = page.getViewport({ scale });
      const baseViewport = page.getViewport({ scale: 1.0 });
      setPageSize({ width: baseViewport.width, height: baseViewport.height });
      const canvas = canvasRef.current;
      canvas.width = viewport.width;
      canvas.height = viewport.height;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      await page.render({ canvasContext: ctx, viewport }).promise;
    });
    return () => {
      cancelled = true;
    };
  }, [pdfDoc, pageNum, scale]);

  const handleDragOver = (e: React.DragEvent) => {
    if (mode === "edit") e.preventDefault();
  };

  const handleDrop = (e: React.DragEvent) => {
    if (mode !== "edit" || !containerRef.current || !onDropNewField) return;
    e.preventDefault();
    const fieldType = e.dataTransfer.getData("application/x-esign-field-type") as FieldType;
    if (!fieldType) return;
    const rect = containerRef.current.getBoundingClientRect();
    const x = Math.max(0, Math.round((e.clientX - rect.left) / scale));
    const y = Math.max(0, Math.round((e.clientY - rect.top) / scale));
    onDropNewField(fieldType, pageNum, x, y);
  };

  const startPointerMove = (e: React.PointerEvent, field: SignatureField) => {
    if (mode !== "edit" || !containerRef.current) return;
    e.stopPropagation();
    onSelectField?.(field.field_id);
    const rect = containerRef.current.getBoundingClientRect();
    dragOffset.current = {
      dx: (e.clientX - rect.left) / scale - field.x,
      dy: (e.clientY - rect.top) / scale - field.y,
    };
    setDraggingId(field.field_id);
  };

  const handlePointerMove = (e: React.PointerEvent) => {
    if (mode !== "edit" || !draggingId || !containerRef.current || !onUpdateField) return;
    const field = fields.find((f) => f.field_id === draggingId);
    if (!field) return;
    const rect = containerRef.current.getBoundingClientRect();
    const nx = Math.max(0, Math.min(pageSize.width - field.width, (e.clientX - rect.left) / scale - dragOffset.current.dx));
    const ny = Math.max(0, Math.min(pageSize.height - field.height, (e.clientY - rect.top) / scale - dragOffset.current.dy));
    onUpdateField({ ...field, x: Math.round(nx), y: Math.round(ny) });
  };

  const pageFields = fields.filter((f) => f.page === pageNum);

  return (
    <div className="flex flex-col gap-3">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white border border-slate-200 rounded-xl px-4 py-2.5 shadow-sm">
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={pageNum <= 1}
            onClick={() => setPageNum((p) => Math.max(1, p - 1))}
            className="p-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 disabled:opacity-40"
          >
            <ChevronLeft className="w-4 h-4" />
          </button>
          <span className="text-xs font-medium text-slate-700">
            Page {pageNum} / {numPages}
          </span>
          <button
            type="button"
            disabled={pageNum >= numPages}
            onClick={() => setPageNum((p) => Math.min(numPages, p + 1))}
            className="p-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 disabled:opacity-40"
          >
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setScale((s) => Math.max(0.6, Number((s - 0.15).toFixed(2))))}
            className="p-1.5 rounded-lg border border-slate-200 hover:bg-slate-50"
          >
            <ZoomOut className="w-4 h-4" />
          </button>
          <span className="text-xs font-mono text-slate-600 w-12 text-center">{Math.round(scale * 100)}%</span>
          <button
            type="button"
            onClick={() => setScale((s) => Math.min(2.0, Number((s + 0.15).toFixed(2))))}
            className="p-1.5 rounded-lg border border-slate-200 hover:bg-slate-50"
          >
            <ZoomIn className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Scrollable Page Surface */}
      <div className="overflow-auto bg-slate-200/80 rounded-xl p-4 flex justify-center min-h-[540px]">
        <div
          ref={containerRef}
          onDragOver={handleDragOver}
          onDrop={handleDrop}
          onPointerMove={handlePointerMove}
          onPointerUp={() => setDraggingId(null)}
          onClick={() => mode === "edit" && onSelectField?.(null)}
          className="relative bg-white shadow-lg border border-slate-300 select-none"
          style={{ width: pageSize.width * scale, height: pageSize.height * scale }}
        >
          <canvas ref={canvasRef} className="block" />

          {pageFields.map((field) => {
            const val = fieldValues[field.field_id];
            const sigVal = val as SignatureValue | undefined;
            const isSelected = selectedFieldId === field.field_id;
            const style: React.CSSProperties = {
              left: field.x * scale,
              top: field.y * scale,
              width: field.width * scale,
              height: field.height * scale,
            };

            if (mode === "edit") {
              return (
                <div
                  key={field.field_id}
                  style={style}
                  onPointerDown={(e) => startPointerMove(e, field)}
                  className={`absolute border-2 rounded px-1.5 flex items-center justify-between text-[11px] font-medium cursor-move shadow-sm ${
                    FIELD_COLORS[field.field_type]
                  } ${isSelected ? "ring-2 ring-offset-1 ring-brand-600 z-20" : "z-10"}`}
                >
                  <span className="truncate">
                    {field.label || field.field_type}
                    {field.required ? " *" : ""}
                    {field.signer_role ? ` (${field.signer_role})` : ""}
                  </span>
                  {onDeleteField && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onDeleteField(field.field_id);
                      }}
                      className="p-0.5 hover:text-rose-600"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  )}
                </div>
              );
            }

            // Sign mode
            if (field.field_type === "signature" || field.field_type === "initials") {
              return (
                <button
                  key={field.field_id}
                  type="button"
                  style={style}
                  onClick={() => onClickSignField?.(field)}
                  className={`absolute border-2 rounded px-1.5 flex items-center justify-center overflow-hidden transition ${
                    sigVal
                      ? "border-emerald-600 bg-white/95"
                      : "border-brand-600 bg-blue-50/90 hover:bg-blue-100 animate-pulse"
                  }`}
                >
                  {sigVal?.image_data_url ? (
                    <img src={sigVal.image_data_url} alt="Signature" className="max-h-full max-w-full object-contain" />
                  ) : sigVal?.text ? (
                    <span className="signature-font-serif text-brand-800 text-base truncate">{sigVal.text}</span>
                  ) : (
                    <span className="text-[11px] font-semibold text-brand-700 truncate">
                      Tap to {field.field_type === "initials" ? "Initial" : "Sign"}
                      {field.required ? " *" : ""}
                    </span>
                  )}
                </button>
              );
            }

            if (field.field_type === "checkbox") {
              return (
                <label
                  key={field.field_id}
                  style={style}
                  className="absolute flex items-center justify-center bg-white/95 border-2 border-purple-600 rounded cursor-pointer"
                >
                  <input
                    type="checkbox"
                    checked={Boolean(val)}
                    onChange={(e) => onChangeFieldValue?.(field.field_id, e.target.checked)}
                    className="w-4 h-4 accent-brand-600"
                  />
                </label>
              );
            }

            return (
              <input
                key={field.field_id}
                type={field.field_type === "date" ? "date" : "text"}
                style={style}
                placeholder={field.label || field.field_type}
                value={typeof val === "string" ? val : ""}
                onChange={(e) => onChangeFieldValue?.(field.field_id, e.target.value)}
                className="absolute border-2 border-brand-600 bg-white/95 rounded px-1.5 text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-brand-600"
              />
            );
          })}
        </div>
      </div>
    </div>
  );
}
