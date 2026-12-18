[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Add-Type -AssemblyName System.Drawing

function New-RoundedRectPath {
    param(
        [float]$X,
        [float]$Y,
        [float]$Width,
        [float]$Height,
        [float]$Radius
    )

    $d = $Radius * 2.0
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddArc($X, $Y, $d, $d, 180, 90)
    $path.AddArc($X + $Width - $d, $Y, $d, $d, 270, 90)
    $path.AddArc($X + $Width - $d, $Y + $Height - $d, $d, $d, 0, 90)
    $path.AddArc($X, $Y + $Height - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-MasterIconBitmap {
    $size = 1024
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.Clear([System.Drawing.Color]::Transparent)

        $pad = 64.0
        $rectSize = [float]($size - 2 * $pad)
        $cornerRadius = 216.0
        $squircle = New-RoundedRectPath -X $pad -Y $pad -Width $rectSize -Height $rectSize -Radius $cornerRadius

        # Diagonal indigo gradient fill (#7A86FF -> #5B68F5 -> #434DE0)
        $p1 = New-Object System.Drawing.PointF($pad, $pad)
        $p2 = New-Object System.Drawing.PointF(($pad + $rectSize), ($pad + $rectSize))
        $grad = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
            $p1,
            $p2,
            [System.Drawing.Color]::FromArgb(255, 122, 134, 255),
            [System.Drawing.Color]::FromArgb(255, 67, 77, 224)
        )
        $blend = New-Object System.Drawing.Drawing2D.ColorBlend(3)
        $blend.Colors = @(
            [System.Drawing.Color]::FromArgb(255, 122, 134, 255),
            [System.Drawing.Color]::FromArgb(255, 91, 104, 245),
            [System.Drawing.Color]::FromArgb(255, 67, 77, 224)
        )
        $blend.Positions = @(0.0, 0.5, 1.0)
        $grad.InterpolationColors = $blend
        $g.FillPath($grad, $squircle)
        $grad.Dispose()

        # Subtle inner edge highlight
        $innerRect = New-RoundedRectPath -X ($pad + 8.0) -Y ($pad + 8.0) -Width ($rectSize - 16.0) -Height ($rectSize - 16.0) -Radius ($cornerRadius - 8.0)
        $borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(56, 255, 255, 255), 14.0)
        $g.DrawPath($borderPen, $innerRect)
        $borderPen.Dispose()
        $innerRect.Dispose()

        # Soft shadow under glyph
        $shadowPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(50, 20, 24, 90), 82.0)
        $shadowPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $shadowPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $shadowPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
        $g.DrawLine($shadowPen, 512.0, 324.0, 512.0, 718.0)
        $chevShadow = @(
            (New-Object System.Drawing.PointF(330.0, 502.0)),
            (New-Object System.Drawing.PointF(512.0, 318.0)),
            (New-Object System.Drawing.PointF(694.0, 502.0))
        )
        $g.DrawLines($shadowPen, $chevShadow)
        $shadowPen.Dispose()

        # Crisp white upward share/broadcast glyph
        $glyphPen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, 78.0)
        $glyphPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $glyphPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $glyphPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
        $g.DrawLine($glyphPen, 512.0, 310.0, 512.0, 704.0)
        $chevPts = @(
            (New-Object System.Drawing.PointF(330.0, 488.0)),
            (New-Object System.Drawing.PointF(512.0, 304.0)),
            (New-Object System.Drawing.PointF(694.0, 488.0))
        )
        $g.DrawLines($glyphPen, $chevPts)
        $glyphPen.Dispose()

        # Lower-right live status dot with halo matching card corner
        $dotCenterX = 768.0
        $dotCenterY = 768.0
        $haloR = 110.0
        $haloBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 67, 77, 224))
        $g.FillEllipse($haloBrush, ($dotCenterX - $haloR), ($dotCenterY - $haloR), ($haloR * 2.0), ($haloR * 2.0))
        $haloBrush.Dispose()

        $dotR = 78.0
        $dotBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 34, 197, 94))
        $g.FillEllipse($dotBrush, ($dotCenterX - $dotR), ($dotCenterY - $dotR), ($dotR * 2.0), ($dotR * 2.0))
        $dotBrush.Dispose()

        $squircle.Dispose()
    } finally {
        $g.Dispose()
    }
    return $bmp
}

function ConvertTo-ResizedPngBytes {
    param(
        [System.Drawing.Bitmap]$Master,
        [int]$TargetSize
    )

    $scaled = New-Object System.Drawing.Bitmap($TargetSize, $TargetSize, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    try {
        $g = [System.Drawing.Graphics]::FromImage($scaled)
        try {
            $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
            $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
            $g.Clear([System.Drawing.Color]::Transparent)
            $g.DrawImage($Master, 0, 0, $TargetSize, $TargetSize)
        } finally {
            $g.Dispose()
        }

        $ms = New-Object System.IO.MemoryStream
        try {
            $scaled.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
            return $ms.ToArray()
        } finally {
            $ms.Dispose()
        }
    } finally {
        $scaled.Dispose()
    }
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$AssetsDir = Join-Path $RepoRoot 'crates\golive-app\assets'
New-Item -ItemType Directory -Path $AssetsDir -Force | Out-Null

$PngOut = Join-Path $AssetsDir 'icon-256.png'
$IcoOut = Join-Path $AssetsDir 'sharecord-br.ico'

$master = New-MasterIconBitmap
try {
    $sizes = @(16, 24, 32, 48, 64, 128, 256)
    $frames = New-Object System.Collections.Generic.List[object]
    foreach ($sz in $sizes) {
        $pngBytes = ConvertTo-ResizedPngBytes -Master $master -TargetSize $sz
        $frames.Add([PSCustomObject]@{
            Size  = $sz
            Bytes = $pngBytes
        })
    }

    $png256 = ($frames | Where-Object { $_.Size -eq 256 } | Select-Object -First 1).Bytes
    [System.IO.File]::WriteAllBytes($PngOut, $png256)

    # Write standard ICO container with PNG-compressed images (supported by Windows Vista+ & GNU windres)
    $fs = [System.IO.File]::Open($IcoOut, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
    try {
        $bw = New-Object System.IO.BinaryWriter($fs)
        try {
            # ICONDIR: Reserved(0), Type(1 = icon), Count
            $bw.Write([uint16]0)
            $bw.Write([uint16]1)
            $bw.Write([uint16]$frames.Count)

            $offset = 6 + (16 * $frames.Count)
            foreach ($frame in $frames) {
                $dimByte = if ($frame.Size -ge 256) { [byte]0 } else { [byte]$frame.Size }
                $bw.Write($dimByte)              # bWidth
                $bw.Write($dimByte)              # bHeight
                $bw.Write([byte]0)               # bColorCount
                $bw.Write([byte]0)               # bReserved
                $bw.Write([uint16]1)             # wPlanes
                $bw.Write([uint16]32)            # wBitCount
                $bw.Write([uint32]$frame.Bytes.Length) # dwBytesInRes
                $bw.Write([uint32]$offset)       # dwImageOffset
                $offset += $frame.Bytes.Length
            }

            foreach ($frame in $frames) {
                $bw.Write([byte[]]$frame.Bytes)
            }
        } finally {
            $bw.Dispose()
        }
    } finally {
        $fs.Dispose()
    }
} finally {
    $master.Dispose()
}

Write-Host "Generated PNG: $PngOut ($((Get-Item -LiteralPath $PngOut).Length) bytes)"
Write-Host "Generated ICO: $IcoOut ($((Get-Item -LiteralPath $IcoOut).Length) bytes)"
