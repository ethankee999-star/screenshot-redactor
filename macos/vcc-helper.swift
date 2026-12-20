// vcc-helper — tiny macOS helper for screenshot-redactor.
//
//   vcc-helper ocr IMAGE.png          → JSON {"lines":[{"words":[{text,x,y,w,h,conf}]}]}
//                                       (normalised 0..1 coords, TOP-left origin)
//   vcc-helper clip-count             → prints NSPasteboard.general.changeCount
//   vcc-helper clip-read OUT.png      → writes the clipboard image as PNG; exit 3 if none
//   vcc-helper clip-write-image IN.png→ puts PNG (+TIFF) on the clipboard; prints changeCount
//   vcc-helper clip-write-text        → puts stdin text on the clipboard; prints changeCount
//
// On-device only: Apple Vision (VNRecognizeTextRequest) + AppKit pasteboard.
// No network APIs are used.  Build:  swiftc -O -o vcc-helper vcc-helper.swift
import AppKit
import Foundation
import Vision

func fail(_ msg: String, _ code: Int32 = 2) -> Never {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
    exit(code)
}

func loadCGImage(_ path: String) -> CGImage {
    let url = URL(fileURLWithPath: path)
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
          let img = CGImageSourceCreateImageAtIndex(src, 0, nil)
    else { fail("cannot read image: \(path)") }
    return img
}

func ocr(_ path: String) {
    let cg = loadCGImage(path)
    let req = VNRecognizeTextRequest()
    req.recognitionLevel = .accurate
    req.usesLanguageCorrection = false  // never "fix" tokens into words
    req.minimumTextHeight = 0.0         // keep small text on full-screen shots
    let handler = VNImageRequestHandler(cgImage: cg, options: [:])
    do {
        try handler.perform([req])
    } catch {
        fail("Vision OCR failed: \(error)")
    }
    let observations = req.results ?? []
    var lines: [[String: Any]] = []
    for obs in observations {
        guard let cand = obs.topCandidates(1).first else { continue }
        let s = cand.string
        var words: [[String: Any]] = []
        var i = s.startIndex
        while i < s.endIndex {
            while i < s.endIndex && s[i].isWhitespace { i = s.index(after: i) }
            if i >= s.endIndex { break }
            var j = i
            while j < s.endIndex && !s[j].isWhitespace { j = s.index(after: j) }
            // per-word box; fall back to the whole line box (over-redacts, never under)
            var box = obs.boundingBox
            if let r = try? cand.boundingBox(for: i..<j) { box = r.boundingBox }
            words.append([
                "text": String(s[i..<j]),
                "x": Double(box.minX), "y": Double(1.0 - box.maxY),
                "w": Double(box.width), "h": Double(box.height),
                "conf": Double(cand.confidence),
            ])
            i = j
        }
        if !words.isEmpty { lines.append(["words": words]) }
    }
    let obj: [String: Any] = ["lines": lines, "width": cg.width, "height": cg.height]
    guard let data = try? JSONSerialization.data(withJSONObject: obj) else { fail("JSON encode failed") }
    FileHandle.standardOutput.write(data)
}

let pb = NSPasteboard.general

func clipRead(_ out: String) {
    var png: Data? = pb.data(forType: .png)
    if png == nil, let tiff = pb.data(forType: .tiff), let rep = NSBitmapImageRep(data: tiff) {
        png = rep.representation(using: .png, properties: [:])
    }
    guard let data = png else { exit(3) }
    do { try data.write(to: URL(fileURLWithPath: out)) } catch { fail("cannot write \(out): \(error)") }
    print(pb.changeCount)
}

func clipWriteImage(_ path: String) {
    guard let data = FileManager.default.contents(atPath: path) else { fail("cannot read \(path)") }
    var types: [NSPasteboard.PasteboardType] = [.png]
    let tiff = NSBitmapImageRep(data: data)?.tiffRepresentation
    if tiff != nil { types.append(.tiff) }
    pb.declareTypes(types, owner: nil)
    guard pb.setData(data, forType: .png) else { fail("pasteboard write failed") }
    if let t = tiff { pb.setData(t, forType: .tiff) }
    print(pb.changeCount)
}

func clipWriteText() {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    let text = String(data: data, encoding: .utf8) ?? ""
    pb.declareTypes([.string], owner: nil)
    guard pb.setString(text, forType: .string) else { fail("pasteboard write failed") }
    print(pb.changeCount)
}

let args = CommandLine.arguments
guard args.count >= 2 else { fail("usage: vcc-helper ocr|clip-count|clip-read|clip-write-image|clip-write-text ...", 1) }
switch args[1] {
case "ocr" where args.count == 3: ocr(args[2])
case "clip-count": print(pb.changeCount)
case "clip-read" where args.count == 3: clipRead(args[2])
case "clip-write-image" where args.count == 3: clipWriteImage(args[2])
case "clip-write-text": clipWriteText()
default: fail("bad arguments: \(args.dropFirst().joined(separator: " "))", 1)
}
