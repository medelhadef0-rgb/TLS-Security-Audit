
def load_websites(file_path):

    websites = []

    try:
        with open(file_path, "r", encoding="utf-8") as file:

            for line in file:

                website = line.strip()

                if website and not website.startswith("#"):
                    websites.append(website)

    except FileNotFoundError:
        print("[ERROR] Website file not found!")

    return websites
