import React, { useRef, useState } from "react";
import { Eraser, PenTool, Type, Upload, X } from "lucide-react";
import type { SignatureValue } from "../types";

interface SignaturePadModalProps {
  open: boolean;
  title: string;
  defaultName: string;
  onClose: () => void;
  onApply: (value: SignatureValue) => void;
}

export function SignaturePadModal({ open, title, defaultName, onClose, onApply }: SignaturePadModalProps) {
  const [tab, setTab] = useState<"type" | "draw" | "upload">("type");
  const [typedText, setTypedText] = useState(defaultName);
  const [uploadedDataUrl, setUploadedDataUrl] = useState<string | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const drawingRef = useRef(false);

  if (!open) return null;

  const getPoint = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    return {
      x: ((e.clientX - rect.left) / rect.width) * e.currentTarget.width,
      y: ((e.clientY - rect.top) / rect.height) * e.currentTarget.height,
    };
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const ctx = canvasRef.current?.getContext("2d");
    if (!ctx) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    const pt = getPoint(e);
    drawingRef.current = true;
    ctx.strokeStyle = "#0b2545";
    ctx.lineWidth = 2.6;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.beginPath();
    ctx.moveTo(pt.x, pt.y);
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!drawingRef.current) return;
    const ctx = canvasRef.current?.getContext("2d");
    if (!ctx) return;
    const pt = getPoint(e);
    ctx.lineTo(pt.x, pt.y);
    ctx.stroke();
  };

  const clearCanvas = () => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    ctx?.clearRect(0, 0, canvas.width, canvas.height);
  };

  const handleUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setUploadedDataUrl(String(reader.result));
    reader.readAsDataURL(file);
  };

  const handleConfirm = () => {
    if (tab === "type") {
      if (!typedText.trim()) return;
      onApply({ mode: "type", text: typedText.trim() });
      return;
    }
    if (tab === "draw" && canvasRef.current) {
      onApply({ mode: "draw", image_data_url: canvasRef.current.toDataURL("image/png") });
      return;
    }
    if (tab === "upload" && uploadedDataUrl) {
      onApply({ mode: "upload", image_data_url: uploadedDataUrl });
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/60 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-white rounded-2xl shadow-xl max-w-lg w-full overflow-hidden border border-slate-200">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <h3 className="font-semibold text-slate-900">{title}</h3>
          <button type="button" onClick={onClose} className="p-1 rounded-lg hover:bg-slate-100">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="grid grid-cols-3 gap-2 bg-slate-100 p-1 rounded-xl">
            <button
              type="button"
              onClick={() => setTab("type")}
              className={`flex items-center justify-center gap-1.5 py-2 rounded-lg text-xs font-medium ${
                tab === "type" ? "bg-white text-brand-700 shadow-sm" : "text-slate-600"
              }`}
            >
              <Type className="w-3.5 h-3.5" /> Type
            </button>
            <button
              type="button"
              onClick={() => setTab("draw")}
              className={`flex items-center justify-center gap-1.5 py-2 rounded-lg text-xs font-medium ${
                tab === "draw" ? "bg-white text-brand-700 shadow-sm" : "text-slate-600"
              }`}
            >
              <PenTool className="w-3.5 h-3.5" /> Draw
            </button>
            <button
              type="button"
              onClick={() => setTab("upload")}
              className={`flex items-center justify-center gap-1.5 py-2 rounded-lg text-xs font-medium ${
                tab === "upload" ? "bg-white text-brand-700 shadow-sm" : "text-slate-600"
              }`}
            >
              <Upload className="w-3.5 h-3.5" /> Upload
            </button>
          </div>

          {tab === "type" && (
            <div className="space-y-3">
              <input
                type="text"
                value={typedText}
                onChange={(e) => setTypedText(e.target.value)}
                placeholder="Type your full name or initials"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
              <div className="h-28 rounded-xl border border-dashed border-slate-300 bg-slate-50 flex items-center justify-center px-4">
                <span className="signature-font-serif text-3xl text-brand-800 truncate">{typedText || "Your Signature"}</span>
              </div>
            </div>
          )}

          {tab === "draw" && (
            <div className="space-y-2">
              <div className="relative rounded-xl border border-slate-300 bg-slate-50 overflow-hidden touch-none">
                <canvas
                  ref={canvasRef}
                  width={480}
                  height={160}
                  onPointerDown={handlePointerDown}
                  onPointerMove={handlePointerMove}
                  onPointerUp={() => {
                    drawingRef.current = false;
                  }}
                  className="w-full h-40 cursor-crosshair touch-none"
                />
              </div>
              <div className="flex justify-between items-center text-xs text-slate-500">
                <span>Sign with mouse, trackpad, stylus, or finger on mobile.</span>
                <button
                  type="button"
                  onClick={clearCanvas}
                  className="inline-flex items-center gap-1 text-slate-700 hover:text-rose-600"
                >
                  <Eraser className="w-3.5 h-3.5" /> Clear
                </button>
              </div>
            </div>
          )}

          {tab === "upload" && (
            <div className="space-y-3">
              <input type="file" accept="image/png,image/jpeg" onChange={handleUpload} className="text-sm" />
              {uploadedDataUrl && (
                <div className="h-28 rounded-xl border border-slate-200 bg-slate-50 flex items-center justify-center p-2">
                  <img src={uploadedDataUrl} alt="Uploaded signature" className="max-h-full max-w-full object-contain" />
                </div>
              )}
            </div>
          )}
        </div>

        <div className="px-5 py-3.5 bg-slate-50 border-t border-slate-200 flex justify-end gap-2">
          <button type="button" onClick={onClose} className="px-4 py-2 text-sm rounded-lg border border-slate-300 hover:bg-white">
            Cancel
          </button>
          <button
            type="button"
            onClick={handleConfirm}
            className="px-4 py-2 text-sm rounded-lg bg-brand-600 text-white font-medium hover:bg-brand-700"
          >
            Adopt & Apply
          </button>
        </div>
      </div>
    </div>
  );
}
