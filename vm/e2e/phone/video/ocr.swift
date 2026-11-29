import Foundation
import Vision
import CoreGraphics
import ImageIO
// usage: ocr <dir-of-jpg> ; one JSON line per file: {"f":name,"w":W,"h":H,"t":[[text,x,y,w,h],...]} (top-left pixels)
let dir = CommandLine.arguments[1]
let files = try! FileManager.default.contentsOfDirectory(atPath: dir).filter { $0.hasSuffix(".jpg") }.sorted()
for f in files {
    let u = URL(fileURLWithPath: dir + "/" + f)
    guard let src = CGImageSourceCreateWithURL(u as CFURL, nil), let img = CGImageSourceCreateImageAtIndex(src, 0, nil) else { continue }
    let W = img.width, H = img.height
    let req = VNRecognizeTextRequest(); req.recognitionLevel = .accurate; req.usesLanguageCorrection = false
    try? VNImageRequestHandler(cgImage: img, options: [:]).perform([req])
    var out: [[Any]] = []
    for o in req.results ?? [] {
        guard let c = o.topCandidates(1).first else { continue }
        let b = o.boundingBox
        out.append([c.string, Int(b.minX * CGFloat(W)), Int((1 - b.maxY) * CGFloat(H)), Int(b.width * CGFloat(W)), Int(b.height * CGFloat(H))])
    }
    let d: [String: Any] = ["f": f, "w": W, "h": H, "t": out]
    print(String(data: try! JSONSerialization.data(withJSONObject: d), encoding: .utf8)!)
}
