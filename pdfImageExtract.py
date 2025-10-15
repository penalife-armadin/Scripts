#!/usr/bin/env python3
"""
PDF Image Extractor

This script extracts all images from a PDF file and saves them to a specified folder.
Supports various image formats including JPEG, PNG, BMP, etc.

Usage:
    python pdf_image_extractor.py <pdf_file> [output_folder]

Example:
    python pdf_image_extractor.py document.pdf ./extracted_images
"""

import fitz  # PyMuPDF
import os
import sys
import argparse
from pathlib import Path


def extract_images_from_pdf(pdf_path, output_folder="extracted_images"):
    """
    Extract all images from a PDF file and save them to the specified folder.
    
    Args:
        pdf_path (str): Path to the PDF file
        output_folder (str): Folder to save extracted images
    
    Returns:
        list: List of saved image file paths
    """
    # Create output folder if it doesn't exist
    Path(output_folder).mkdir(parents=True, exist_ok=True)
    
    # Open the PDF file
    try:
        pdf_document = fitz.open(pdf_path)
    except Exception as e:
        print(f"Error opening PDF file: {e}")
        return []
    
    extracted_images = []
    image_count = 0
    
    print(f"Processing PDF: {pdf_path}")
    print(f"Total pages: {len(pdf_document)}")
    
    # Iterate through each page
    for page_num in range(len(pdf_document)):
        page = pdf_document[page_num]
        
        # Get list of images on the page
        image_list = page.get_images()
        
        print(f"Page {page_num + 1}: Found {len(image_list)} images")
        
        # Extract each image
        for img_index, img in enumerate(image_list):
            try:
                # Get the XREF of the image
                xref = img[0]
                
                # Extract the image
                pix = fitz.Pixmap(pdf_document, xref)
                
                # Skip if image is too small (likely not useful)
                if pix.width < 50 or pix.height < 50:
                    pix = None
                    continue
                
                # Convert CMYK to RGB if necessary
                if pix.n - pix.alpha < 4:  # GRAY or RGB
                    img_data = pix.tobytes("png")
                    img_ext = "png"
                else:  # CMYK: convert to RGB first
                    pix1 = fitz.Pixmap(fitz.csRGB, pix)
                    img_data = pix1.tobytes("png")
                    img_ext = "png"
                    pix1 = None
                
                # Generate filename
                filename = f"page_{page_num + 1:03d}_img_{img_index + 1:03d}.{img_ext}"
                filepath = os.path.join(output_folder, filename)
                
                # Save the image
                with open(filepath, "wb") as img_file:
                    img_file.write(img_data)
                
                extracted_images.append(filepath)
                image_count += 1
                
                print(f"  Saved: {filename} ({pix.width}x{pix.height})")
                
                # Clean up
                pix = None
                
            except Exception as e:
                print(f"  Error extracting image {img_index + 1} from page {page_num + 1}: {e}")
                continue
    
    # Close the PDF document
    pdf_document.close()
    
    print(f"\nExtraction complete!")
    print(f"Total images extracted: {image_count}")
    print(f"Images saved to: {os.path.abspath(output_folder)}")
    
    return extracted_images


def main():
    """Main function to handle command line arguments and run the extraction."""
    parser = argparse.ArgumentParser(
        description="Extract images from a PDF file",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python pdf_image_extractor.py document.pdf
  python pdf_image_extractor.py document.pdf ./my_images
  python pdf_image_extractor.py /path/to/document.pdf /path/to/output/folder
        """
    )
    
    parser.add_argument(
        "pdf_file",
        help="Path to the PDF file to extract images from"
    )
    
    parser.add_argument(
        "output_folder",
        nargs="?",
        default="extracted_images",
        help="Folder to save extracted images (default: extracted_images)"
    )
    
    args = parser.parse_args()
    
    # Check if PDF file exists
    if not os.path.exists(args.pdf_file):
        print(f"Error: PDF file '{args.pdf_file}' not found.")
        sys.exit(1)
    
    # Check if it's actually a PDF file
    if not args.pdf_file.lower().endswith('.pdf'):
        print(f"Warning: '{args.pdf_file}' doesn't have a .pdf extension.")
    
    # Extract images
    extracted_images = extract_images_from_pdf(args.pdf_file, args.output_folder)
    
    if extracted_images:
        print(f"\nSuccessfully extracted {len(extracted_images)} images.")
        print("Extracted files:")
        for img_path in extracted_images:
            print(f"  - {img_path}")
    else:
        print("\nNo images were extracted from the PDF.")
        sys.exit(1)


if __name__ == "__main__":
    main()